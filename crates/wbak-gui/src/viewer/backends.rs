use std::io::Cursor;
use std::num::NonZero;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::Instant;

use image::AnimationDecoder;
use image::codecs::gif::GifDecoder;
use rodio::buffer::SamplesBuffer;
use rodio::{Decoder, DeviceSinkBuilder, MixerDeviceSink, Player, Source};

#[cfg(any(target_os = "windows", unix))]
use super::DecodedVideoFrame;
#[cfg(any(target_os = "windows", unix))]
use super::VideoStatus;
use super::{
    AudioPlayerBackend, AudioSession, AudioStatus, DecodedImageAsset, DecodedImageFrame,
    ImageDecoderBackend, VideoDecoderBackend, VideoSession,
};

pub struct StandardImageBackend;

impl ImageDecoderBackend for StandardImageBackend {
    fn decode(&self, bytes: &[u8], file_name: &str) -> Result<DecodedImageAsset, String> {
        let is_gif = file_name.to_ascii_lowercase().ends_with(".gif")
            || bytes.starts_with(b"GIF87a")
            || bytes.starts_with(b"GIF89a");

        if is_gif
            && let Ok(decoder) = GifDecoder::new(Cursor::new(bytes))
            && let Ok(raw_frames) = decoder.into_frames().collect_frames()
            && !raw_frames.is_empty()
        {
            let frame_count = raw_frames.len();
            let frames = raw_frames
                .into_iter()
                .map(|f| {
                    let (numer, denom) = f.delay().numer_denom_ms();
                    // let delay_ms = if denom > 0 {
                    //     (numer / denom).max(20)
                    // } else {
                    //     80
                    // };
                    let delay_ms = numer.checked_div(denom).map(|n| n.max(20)).unwrap_or(80);
                    let buf = f.into_buffer();
                    DecodedImageFrame {
                        width: buf.width(),
                        height: buf.height(),
                        rgba: buf.into_raw(),
                        delay_ms,
                    }
                })
                .collect();

            return Ok(DecodedImageAsset {
                frames,
                format_label: if frame_count > 1 {
                    format!("Animated GIF ({frame_count} frames)")
                } else {
                    "GIF".to_string()
                },
            });
        }

        let fmt_label = image::guess_format(bytes)
            .map(|f| format!("{f:?}"))
            .unwrap_or_else(|_| "Image".to_string());

        let img = image::load_from_memory(bytes)
            .map_err(|e| format!("Failed decoding image in memory: {e}"))?;
        let rgba = img.to_rgba8();

        Ok(DecodedImageAsset {
            frames: vec![DecodedImageFrame {
                width: rgba.width(),
                height: rgba.height(),
                rgba: rgba.into_raw(),
                delay_ms: 0,
            }],
            format_label: fmt_label,
        })
    }
}

pub struct RodioAudioBackend;

struct DecodedPcmTrack {
    channels: u16,
    sample_rate: u32,
    samples: Arc<Vec<f32>>,
    duration_ms: u64,
    waveform_bars: [f32; 32],
    backend_name: String,
}

#[cfg(any(target_os = "windows", unix))]
fn pcm_i16_to_track(
    channels: u16,
    sample_rate: u32,
    pcm_i16: &[i16],
    reported_dur_ms: Option<u64>,
    backend_name: &str,
) -> DecodedPcmTrack {
    let ch = channels.max(1);
    let sr = sample_rate.max(1);
    let samples: Vec<f32> = pcm_i16.iter().map(|&s| s as f32 / 32768.0).collect();
    let computed_ms = ((samples.len() as u128 * 1000) / (sr as u128 * ch as u128)) as u64;
    let duration_ms = reported_dur_ms.unwrap_or(computed_ms).max(computed_ms);
    let waveform_bars = compute_waveform_from_f32(&samples);
    DecodedPcmTrack {
        channels: ch,
        sample_rate: sr,
        samples: Arc::new(samples),
        duration_ms,
        waveform_bars,
        backend_name: backend_name.to_string(),
    }
}

fn decode_audio_track_in_memory(
    bytes: Arc<[u8]>,
    file_name: &str,
) -> Result<DecodedPcmTrack, String> {
    // 1. On Windows, prefer Windows Media Foundation PCM decoding on an isolated MTA worker thread.
    //    This natively supports MP3, M4A/AAC, WAV, FLAC, WMA, and MP4/MOV/MKV audio tracks without
    //    hitting Symphonia ReadSeekSource `byte_len() -> None` SeekError panics.
    #[cfg(target_os = "windows")]
    {
        if let Ok((channels, sample_rate, pcm_i16, reported_dur_ms)) =
            win_mf::decode_audio_pcm_in_memory(bytes.clone(), file_name)
        {
            return Ok(pcm_i16_to_track(
                channels,
                sample_rate,
                &pcm_i16,
                reported_dur_ms,
                "Windows Media Foundation + Rodio (In-Memory PCM)",
            ));
        }
    }

    // 2. Try pure-Rust Rodio / Symphonia wrapped in `catch_unwind` so internal symphonia decoder
    //    panics (such as `symphonia.rs:44` unreachable SeekError) never crash the application.
    let bytes_for_fallback = bytes.clone();
    let fallback_res = catch_unwind(AssertUnwindSafe(
        move || -> Result<DecodedPcmTrack, String> {
            let decoder = Decoder::new(Cursor::new(bytes_for_fallback))
                .map_err(|e| format!("Failed decoding audio stream in memory: {e}"))?;
            let ch = decoder.channels().get();
            let sr = decoder.sample_rate().get();
            let samples: Vec<f32> = decoder.collect();
            if samples.is_empty() {
                return Err("Audio stream decoded 0 PCM samples".to_string());
            }
            let duration_ms = ((samples.len() as u128 * 1000) / (sr as u128 * ch as u128)) as u64;
            let waveform_bars = compute_waveform_from_f32(&samples);
            Ok(DecodedPcmTrack {
                channels: ch,
                sample_rate: sr,
                samples: Arc::new(samples),
                duration_ms,
                waveform_bars,
                backend_name: "Rodio / Symphonia (In-Memory PCM)".to_string(),
            })
        },
    ));

    let symphonia_err = match fallback_res {
        Ok(Ok(track)) => return Ok(track),
        Ok(Err(e)) => e,
        Err(_) => format!("Unsupported or non-seekable audio container in '{file_name}'"),
    };

    // 3. On Linux/Unix, fall back to in-memory FFmpeg PCM decoding for codecs/containers
    //    unsupported by Symphonia (AAC/M4A, Opus, WMA, MP4/MKV/WebM/MOV/AVI audio tracks).
    #[cfg(unix)]
    {
        unix_ffmpeg::decode_audio_pcm_in_memory(bytes, file_name)
            .map(|(channels, sample_rate, pcm_i16, reported_dur_ms)| {
                pcm_i16_to_track(
                    channels,
                    sample_rate,
                    &pcm_i16,
                    reported_dur_ms,
                    "FFmpeg + Rodio (In-Memory PCM)",
                )
            })
            .map_err(|ff_err| format!("{symphonia_err}; {ff_err}"))
    }
    #[cfg(not(unix))]
    {
        Err(symphonia_err)
    }
}

struct ActiveRodioSession {
    device_sink: MixerDeviceSink,
    player: Player,
    track: DecodedPcmTrack,
    volume: f32,
    muted: bool,
    accumulated_ms: u64,
    last_resume: Option<Instant>,
}

impl ActiveRodioSession {
    fn append_from_ms(&mut self, start_ms: u64) {
        let ch = self.track.channels.max(1) as usize;
        let sr = self.track.sample_rate.max(1) as u128;
        let frame_offset = ((start_ms as u128 * sr) / 1000) as usize;
        let raw_sample_offset = frame_offset
            .saturating_mul(ch)
            .min(self.track.samples.len());
        let aligned_offset = raw_sample_offset - (raw_sample_offset % ch);

        let slice = if aligned_offset < self.track.samples.len() {
            self.track.samples[aligned_offset..].to_vec()
        } else {
            Vec::new()
        };

        if !slice.is_empty() {
            let source = SamplesBuffer::new(
                NonZero::new(self.track.channels.max(1)).unwrap(),
                NonZero::new(self.track.sample_rate.max(1)).unwrap(),
                slice,
            );
            self.player.append(source);
        }
    }

    fn rebuild_player_at(&mut self, start_ms: u64, play_immediately: bool) {
        self.player.stop();
        self.player = Player::connect_new(self.device_sink.mixer());
        let eff_vol = if self.muted { 0.0 } else { self.volume };
        self.player.set_volume(eff_vol);
        self.append_from_ms(start_ms);
        if play_immediately {
            self.player.play();
            self.last_resume = Some(Instant::now());
        } else {
            self.player.pause();
            self.last_resume = None;
        }
        self.accumulated_ms = start_ms.min(self.track.duration_ms);
    }

    fn current_elapsed_ms(&self) -> u64 {
        let live = self
            .last_resume
            .map(|t| t.elapsed().as_millis() as u64)
            .unwrap_or(0);
        self.accumulated_ms
            .saturating_add(live)
            .min(self.track.duration_ms)
    }
}

impl AudioSession for ActiveRodioSession {
    fn play(&mut self) {
        if self.player.empty() {
            self.rebuild_player_at(0, true);
            return;
        }
        self.player.play();
        if self.last_resume.is_none() {
            self.last_resume = Some(Instant::now());
        }
    }

    fn pause(&mut self) {
        self.player.pause();
        if let Some(t) = self.last_resume.take() {
            self.accumulated_ms = self
                .accumulated_ms
                .saturating_add(t.elapsed().as_millis() as u64)
                .min(self.track.duration_ms);
        }
    }

    fn stop(&mut self) {
        self.rebuild_player_at(0, false);
    }

    fn seek_ms(&mut self, pos_ms: u64) {
        let was_playing = !self.player.is_paused() && !self.player.empty();
        let clamped = pos_ms.min(self.track.duration_ms);
        self.rebuild_player_at(clamped, was_playing);
    }

    fn set_volume(&mut self, volume: f32) {
        self.volume = volume.clamp(0.0, 1.5);
        if !self.muted {
            self.player.set_volume(self.volume);
        }
    }

    fn set_muted(&mut self, muted: bool) {
        self.muted = muted;
        self.player
            .set_volume(if muted { 0.0 } else { self.volume });
    }

    fn status(&mut self) -> AudioStatus {
        if self.player.empty()
            && self.last_resume.is_some()
            && let Some(t) = self.last_resume.take()
        {
            self.accumulated_ms = self
                .accumulated_ms
                .saturating_add(t.elapsed().as_millis() as u64)
                .min(self.track.duration_ms);
        }
        let is_playing = !self.player.is_paused() && !self.player.empty();
        AudioStatus {
            is_playing,
            elapsed_ms: self.current_elapsed_ms(),
            duration_ms: Some(self.track.duration_ms),
            volume: self.volume,
            muted: self.muted,
            waveform_bars: self.track.waveform_bars,
            backend_name: self.track.backend_name.clone(),
        }
    }
}

fn compute_waveform_from_f32(samples: &[f32]) -> [f32; 32] {
    let mut bars = [0.08f32; 32];
    if samples.is_empty() {
        return bars;
    }
    let chunk_len = (samples.len() / 32).max(1);
    for (i, bar) in bars.iter_mut().enumerate() {
        let start = i * chunk_len;
        if start >= samples.len() {
            break;
        }
        let end = (start + chunk_len).min(samples.len());
        let slice = &samples[start..end];
        let step = (slice.len() / 256).max(1);
        let mut sum_sq = 0.0f64;
        let mut count = 0usize;
        for &s in slice.iter().step_by(step) {
            let norm = s as f64;
            sum_sq += norm * norm;
            count += 1;
        }
        if count > 0 {
            let rms = (sum_sq / count as f64).sqrt() as f32;
            *bar = (rms * 2.2).clamp(0.08, 1.0);
        }
    }
    bars
}

impl AudioPlayerBackend for RodioAudioBackend {
    fn open_memory(
        &self,
        bytes: Arc<[u8]>,
        file_name: &str,
    ) -> Result<Box<dyn AudioSession>, String> {
        let track = decode_audio_track_in_memory(bytes, file_name)?;

        let device_sink = catch_unwind(DeviceSinkBuilder::open_default_sink)
            .map_err(|_| "Audio output stream initialization panicked".to_string())?
            .map_err(|e| format!("Failed opening system audio output device: {e}"))?;
        let player = Player::connect_new(device_sink.mixer());

        let mut session = ActiveRodioSession {
            device_sink,
            player,
            track,
            volume: 0.85,
            muted: false,
            accumulated_ms: 0,
            last_resume: Some(Instant::now()),
        };

        session.player.set_volume(session.volume);
        session.append_from_ms(0);
        session.player.play();

        Ok(Box::new(session))
    }
}

pub struct PlatformVideoBackend;

impl VideoDecoderBackend for PlatformVideoBackend {
    fn open_memory(
        &self,
        bytes: Arc<[u8]>,
        file_name: &str,
    ) -> Result<Box<dyn VideoSession>, String> {
        #[cfg(target_os = "windows")]
        {
            win_mf::WindowsMfVideoSession::open(bytes, file_name)
                .map(|s| Box::new(s) as Box<dyn VideoSession>)
        }
        #[cfg(unix)]
        {
            unix_ffmpeg::UnixFfmpegVideoSession::open(bytes, file_name)
                .map(|s| Box::new(s) as Box<dyn VideoSession>)
        }
        #[cfg(not(any(target_os = "windows", unix)))]
        {
            let _ = (bytes, file_name);
            Err("No native video decoder backend registered for this OS yet (implement VideoDecoderBackend).".to_string())
        }
    }
}

#[cfg(target_os = "windows")]
mod win_mf {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::ptr::null_mut;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
    use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
    use std::thread;
    use std::time::{Duration, Instant};

    use windows::Win32::Media::MediaFoundation::{
        IMFAttributes, IMFByteStream, IMFMediaBuffer, IMFMediaType, IMFSample, IMFSourceReader,
        MF_API_VERSION, MF_BYTESTREAM_CONTENT_TYPE, MF_BYTESTREAM_ORIGIN_NAME,
        MF_MT_AUDIO_BITS_PER_SAMPLE, MF_MT_AUDIO_NUM_CHANNELS, MF_MT_AUDIO_SAMPLES_PER_SECOND,
        MF_MT_DEFAULT_STRIDE, MF_MT_FRAME_SIZE, MF_MT_MAJOR_TYPE, MF_MT_SUBTYPE, MF_PD_DURATION,
        MF_SDK_VERSION, MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING,
        MF_SOURCE_READER_FIRST_AUDIO_STREAM, MF_SOURCE_READER_FIRST_VIDEO_STREAM,
        MF_SOURCE_READER_MEDIASOURCE, MF_SOURCE_READERF_CURRENTMEDIATYPECHANGED,
        MF_SOURCE_READERF_ENDOFSTREAM, MF_SOURCE_READERF_ERROR, MFAudioFormat_PCM,
        MFCreateAttributes, MFCreateMFByteStreamOnStream, MFCreateMediaType,
        MFCreateSourceReaderFromByteStream, MFMediaType_Audio, MFMediaType_Video, MFSTARTUP_FULL,
        MFStartup, MFVideoFormat_RGB32,
    };
    use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx};
    use windows::Win32::UI::Shell::SHCreateMemStream;
    use windows::core::{GUID, HSTRING, Interface};

    use super::{
        AudioPlayerBackend, AudioSession, DecodedVideoFrame, RodioAudioBackend, VideoSession,
        VideoStatus,
    };

    pub const MF_VERSION_COMBINED: u32 = (MF_SDK_VERSION << 16) | MF_API_VERSION;

    fn guess_mime_type(file_name: &str, bytes: &[u8]) -> Option<&'static str> {
        let lower = file_name.to_ascii_lowercase();
        let ext = lower.rsplit_once('.').map(|(_, e)| e).unwrap_or_default();
        match ext {
            "mp4" | "m4v" => return Some("video/mp4"),
            "mov" => return Some("video/quicktime"),
            "mkv" => return Some("video/x-matroska"),
            "webm" => return Some("video/webm"),
            "avi" => return Some("video/x-msvideo"),
            "wmv" => return Some("video/x-ms-wmv"),
            "mp3" => return Some("audio/mpeg"),
            "m4a" | "aac" => return Some("audio/mp4"),
            "wav" => return Some("audio/wav"),
            "flac" => return Some("audio/flac"),
            "wma" => return Some("audio/x-ms-wma"),
            "ogg" | "oga" | "opus" => return Some("audio/ogg"),
            _ => {}
        }
        if bytes.len() > 12 && &bytes[4..8] == b"ftyp" {
            return Some("video/mp4");
        }
        if bytes.starts_with(b"ID3") {
            return Some("audio/mpeg");
        }
        if bytes.starts_with(b"fLaC") {
            return Some("audio/flac");
        }
        if bytes.len() > 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
            return Some("audio/wav");
        }
        None
    }

    /// Creates an in-memory `IMFSourceReader`.
    /// Must always be called on an MTA worker thread so `SHCreateMemStream` lives in the same
    /// Multi-Threaded Apartment as Media Foundation's workqueue threads.
    fn create_in_memory_source_reader(
        bytes: &[u8],
        file_name: &str,
    ) -> Result<IMFSourceReader, String> {
        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            MFStartup(MF_VERSION_COMBINED, MFSTARTUP_FULL)
                .map_err(|e| format!("MFStartup failed: {e}"))?;

            let mem_stream = SHCreateMemStream(Some(bytes)).ok_or_else(|| {
                "SHCreateMemStream failed to allocate in-memory IStream".to_string()
            })?;

            let byte_stream: IMFByteStream = MFCreateMFByteStreamOnStream(&mem_stream)
                .map_err(|e| format!("MFCreateMFByteStreamOnStream failed: {e}"))?;

            if let Ok(bs_attrs) = byte_stream.cast::<IMFAttributes>() {
                let clean_name = file_name
                    .rsplit_once(['/', '\\'])
                    .map(|(_, n)| n)
                    .unwrap_or(file_name);
                let _ = bs_attrs.SetString(&MF_BYTESTREAM_ORIGIN_NAME, &HSTRING::from(clean_name));
                if let Some(mime) = guess_mime_type(clean_name, bytes) {
                    let _ = bs_attrs.SetString(&MF_BYTESTREAM_CONTENT_TYPE, &HSTRING::from(mime));
                }
            }

            let mut reader_attrs: Option<IMFAttributes> = None;
            MFCreateAttributes(&mut reader_attrs, 2)
                .map_err(|e| format!("MFCreateAttributes failed: {e}"))?;
            if let Some(ref attrs) = reader_attrs {
                let _ = attrs.SetUINT32(&MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING, 1);
            }

            MFCreateSourceReaderFromByteStream(&byte_stream, reader_attrs.as_ref()).map_err(|e| {
                format!("MFCreateSourceReaderFromByteStream failed for '{file_name}': {e}")
            })
        }
    }

    fn query_duration_ms(reader: &IMFSourceReader) -> Option<u64> {
        unsafe {
            let prop = reader
                .GetPresentationAttribute(MF_SOURCE_READER_MEDIASOURCE.0 as u32, &MF_PD_DURATION)
                .ok()?;
            let raw_bytes: &[u8] = std::slice::from_raw_parts(
                (&prop as *const _) as *const u8,
                std::mem::size_of_val(&prop),
            );
            let vt = u16::from_le_bytes([raw_bytes[0], raw_bytes[1]]);
            if vt == 21 || vt == 20 {
                let hns = u64::from_le_bytes(raw_bytes[8..16].try_into().ok()?);
                return Some(hns / 10_000);
            }
            None
        }
    }

    /// Decodes an audio stream in memory on a dedicated MTA worker thread so it never deadlocks
    /// with `winit`'s STA GUI thread.
    pub fn decode_audio_pcm_in_memory(
        bytes: Arc<[u8]>,
        file_name: &str,
    ) -> Result<(u16, u32, Vec<i16>, Option<u64>), String> {
        let fname = file_name.to_string();
        let handle = thread::spawn(move || {
            let res = catch_unwind(AssertUnwindSafe(|| decode_audio_pcm_on_mta(&bytes, &fname)));
            match res {
                Ok(inner) => inner,
                Err(_) => Err("Media Foundation audio decoder panicked".to_string()),
            }
        });

        handle
            .join()
            .map_err(|_| "Media Foundation audio worker thread failed".to_string())?
    }

    fn decode_audio_pcm_on_mta(
        bytes: &[u8],
        file_name: &str,
    ) -> Result<(u16, u32, Vec<i16>, Option<u64>), String> {
        unsafe {
            let reader = create_in_memory_source_reader(bytes, file_name)?;
            let stream_idx = MF_SOURCE_READER_FIRST_AUDIO_STREAM.0 as u32;

            let pcm_type: IMFMediaType =
                MFCreateMediaType().map_err(|e| format!("MFCreateMediaType failed: {e}"))?;
            pcm_type
                .SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Audio)
                .map_err(|e| format!("SetGUID MajorType failed: {e}"))?;
            pcm_type
                .SetGUID(&MF_MT_SUBTYPE, &MFAudioFormat_PCM)
                .map_err(|e| format!("SetGUID Subtype PCM failed: {e}"))?;
            let _ = pcm_type.SetUINT32(&MF_MT_AUDIO_BITS_PER_SAMPLE, 16);

            reader
                .SetCurrentMediaType(stream_idx, None, &pcm_type)
                .map_err(|e| format!("SetCurrentMediaType(Audio PCM) failed: {e}"))?;

            let actual_type = reader
                .GetCurrentMediaType(stream_idx)
                .map_err(|e| format!("GetCurrentMediaType(Audio) failed: {e}"))?;
            let channels = actual_type
                .GetUINT32(&MF_MT_AUDIO_NUM_CHANNELS)
                .unwrap_or(2)
                .max(1) as u16;
            let sample_rate = actual_type
                .GetUINT32(&MF_MT_AUDIO_SAMPLES_PER_SECOND)
                .unwrap_or(44100)
                .max(1);
            let duration_ms = query_duration_ms(&reader);

            let mut pcm_samples = Vec::new();
            let eos_or_err = (MF_SOURCE_READERF_ENDOFSTREAM.0 | MF_SOURCE_READERF_ERROR.0) as u32;

            loop {
                let mut flags: u32 = 0;
                let mut sample: Option<IMFSample> = None;
                reader
                    .ReadSample(
                        stream_idx,
                        0,
                        None,
                        Some(&mut flags),
                        None,
                        Some(&mut sample),
                    )
                    .map_err(|e| format!("ReadSample(Audio) failed: {e}"))?;

                if (flags & eos_or_err) != 0 {
                    break;
                }
                let Some(sample) = sample else {
                    if flags != 0 {
                        continue;
                    }
                    break;
                };
                let Ok(buffer): Result<IMFMediaBuffer, _> = sample.ConvertToContiguousBuffer()
                else {
                    continue;
                };
                let mut ptr: *mut u8 = null_mut();
                let mut cur_len: u32 = 0;
                if buffer.Lock(&mut ptr, None, Some(&mut cur_len)).is_ok() {
                    if !ptr.is_null() && cur_len >= 2 {
                        let byte_slice = std::slice::from_raw_parts(ptr, cur_len as usize);
                        for chunk in byte_slice.as_chunks::<2>().0 {
                            pcm_samples.push(i16::from_le_bytes([chunk[0], chunk[1]]));
                        }
                    }
                    let _ = buffer.Unlock();
                }
            }

            if pcm_samples.is_empty() {
                return Err("No PCM audio samples decoded from media stream".to_string());
            }

            Ok((channels, sample_rate, pcm_samples, duration_ms))
        }
    }

    pub struct WindowsMfVideoSession {
        frame_rx: Receiver<DecodedVideoFrame>,
        latest_frame: Option<DecodedVideoFrame>,
        audio_session: Option<Box<dyn AudioSession>>,
        is_playing: Arc<AtomicBool>,
        stop_signal: Arc<AtomicBool>,
        restart_signal: Arc<AtomicBool>,
        seek_requested: Arc<AtomicBool>,
        seek_target_ms: Arc<AtomicU64>,
        position_ms: Arc<AtomicU64>,
        duration_ms: Option<u64>,
        width: Arc<AtomicU32>,
        height: Arc<AtomicU32>,
        finished: Arc<AtomicBool>,
        volume: f32,
        muted: bool,
    }

    impl WindowsMfVideoSession {
        pub fn open(bytes: Arc<[u8]>, file_name: &str) -> Result<Self, String> {
            let (frame_tx, frame_rx): (SyncSender<DecodedVideoFrame>, Receiver<DecodedVideoFrame>) =
                sync_channel(3);
            let (init_tx, init_rx) = sync_channel::<Result<(u32, u32, Option<u64>), String>>(1);

            let is_playing = Arc::new(AtomicBool::new(true));
            let stop_signal = Arc::new(AtomicBool::new(false));
            let restart_signal = Arc::new(AtomicBool::new(false));
            let seek_requested = Arc::new(AtomicBool::new(false));
            let seek_target_ms = Arc::new(AtomicU64::new(0));
            let position_ms = Arc::new(AtomicU64::new(0));
            let width = Arc::new(AtomicU32::new(0));
            let height = Arc::new(AtomicU32::new(0));
            let finished = Arc::new(AtomicBool::new(false));

            let thread_bytes = bytes.clone();
            let thread_playing = is_playing.clone();
            let thread_stop = stop_signal.clone();
            let thread_restart = restart_signal.clone();
            let thread_seek_req = seek_requested.clone();
            let thread_seek_target = seek_target_ms.clone();
            let thread_pos = position_ms.clone();
            let thread_w = width.clone();
            let thread_h = height.clone();
            let thread_fin = finished.clone();
            let fname = file_name.to_string();

            // Spawn the video worker on an MTA thread first so COM / Media Foundation never
            // touches the winit STA GUI thread.
            thread::spawn(move || {
                let _ = catch_unwind(AssertUnwindSafe(move || {
                    video_worker_loop(
                        thread_bytes,
                        fname,
                        init_tx,
                        frame_tx,
                        thread_playing,
                        thread_stop,
                        thread_restart,
                        thread_seek_req,
                        thread_seek_target,
                        thread_pos,
                        thread_w,
                        thread_h,
                        thread_fin,
                    );
                }));
            });

            let (init_w, init_h, mut duration_ms) = init_rx
                .recv_timeout(Duration::from_secs(10))
                .map_err(|_| {
                    "Timed out initializing Media Foundation video decoder".to_string()
                })??;

            width.store(init_w, Ordering::Relaxed);
            height.store(init_h, Ordering::Relaxed);

            // Open optional synchronized in-memory audio track (safe if video has no audio stream)
            let mut audio_session = RodioAudioBackend.open_memory(bytes, file_name).ok();
            if duration_ms.is_none()
                && let Some(ref mut audio) = audio_session
            {
                duration_ms = audio.status().duration_ms;
            }

            Ok(Self {
                frame_rx,
                latest_frame: None,
                audio_session,
                is_playing,
                stop_signal,
                restart_signal,
                seek_requested,
                seek_target_ms,
                position_ms,
                duration_ms,
                width,
                height,
                finished,
                volume: 0.85,
                muted: false,
            })
        }
    }

    unsafe fn seek_source_reader_ms(reader: &IMFSourceReader, target_ms: u64) -> bool {
        unsafe {
            let mut prop = std::mem::zeroed();
            let raw: &mut [u8] = std::slice::from_raw_parts_mut(
                (&mut prop as *mut _) as *mut u8,
                std::mem::size_of_val(&prop),
            );
            raw[0..2].copy_from_slice(&20u16.to_le_bytes()); // VT_I8 = 20 (100-ns units)
            let hns = (target_ms as i64).saturating_mul(10_000);
            raw[8..16].copy_from_slice(&hns.to_le_bytes());

            let _ = reader.Flush(MF_SOURCE_READER_FIRST_VIDEO_STREAM.0 as u32);
            reader.SetCurrentPosition(&GUID::zeroed(), &prop).is_ok()
        }
    }

    fn configure_video_reader(
        bytes: &[u8],
        file_name: &str,
    ) -> Result<(IMFSourceReader, u32, u32, i32, Option<u64>), String> {
        unsafe {
            let reader = create_in_memory_source_reader(bytes, file_name)?;
            let v_idx = MF_SOURCE_READER_FIRST_VIDEO_STREAM.0 as u32;
            let out_type: IMFMediaType =
                MFCreateMediaType().map_err(|e| format!("MFCreateMediaType failed: {e}"))?;
            out_type
                .SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
                .map_err(|e| format!("SetGUID Video failed: {e}"))?;
            out_type
                .SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_RGB32)
                .map_err(|e| format!("SetGUID RGB32 failed: {e}"))?;
            reader
                .SetCurrentMediaType(v_idx, None, &out_type)
                .map_err(|e| {
                    format!("Media Foundation could not configure RGB32 video decoder: {e}")
                })?;

            let current = reader
                .GetCurrentMediaType(v_idx)
                .map_err(|e| format!("GetCurrentMediaType(Video) failed: {e}"))?;
            let packed = current.GetUINT64(&MF_MT_FRAME_SIZE).unwrap_or(0);
            let w = (packed >> 32) as u32;
            let h = (packed & 0xFFFF_FFFF) as u32;
            let s = current
                .GetUINT32(&MF_MT_DEFAULT_STRIDE)
                .map(|v| v as i32)
                .unwrap_or((w * 4) as i32);
            let dur = query_duration_ms(&reader);
            Ok((reader, w, h, s, dur))
        }
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn video_worker_loop(
        bytes: Arc<[u8]>,
        file_name: String,
        init_tx: SyncSender<Result<(u32, u32, Option<u64>), String>>,
        frame_tx: SyncSender<DecodedVideoFrame>,
        is_playing: Arc<AtomicBool>,
        stop_signal: Arc<AtomicBool>,
        restart_signal: Arc<AtomicBool>,
        seek_requested: Arc<AtomicBool>,
        seek_target_ms: Arc<AtomicU64>,
        position_ms: Arc<AtomicU64>,
        width_out: Arc<AtomicU32>,
        height_out: Arc<AtomicU32>,
        finished: Arc<AtomicBool>,
    ) {
        let mut first_pass = true;
        let v_idx = MF_SOURCE_READER_FIRST_VIDEO_STREAM.0 as u32;
        let eos_or_err = (MF_SOURCE_READERF_ENDOFSTREAM.0 | MF_SOURCE_READERF_ERROR.0) as u32;

        'outer: loop {
            if stop_signal.load(Ordering::Relaxed) {
                break;
            }

            let (reader, mut width, mut height, mut stride, dur) =
                match configure_video_reader(&bytes, &file_name) {
                    Ok(tuple) => tuple,
                    Err(e) => {
                        if first_pass {
                            let _ = init_tx.send(Err(e));
                        }
                        break;
                    }
                };

            if first_pass {
                first_pass = false;
                let _ = init_tx.send(Ok((width, height, dur)));
            }

            width_out.store(width, Ordering::Relaxed);
            height_out.store(height, Ordering::Relaxed);
            finished.store(false, Ordering::Relaxed);

            let mut force_decode_one_frame = false;
            if seek_requested.swap(false, Ordering::Relaxed) {
                let target_ms = seek_target_ms.load(Ordering::Relaxed);
                let _ = unsafe { seek_source_reader_ms(&reader, target_ms) };
                position_ms.store(target_ms, Ordering::Relaxed);
                force_decode_one_frame = true;
            } else {
                position_ms.store(0, Ordering::Relaxed);
            }

            let mut wall_anchor: Option<Instant> = None;
            let mut media_anchor_ms: u64 = 0;

            loop {
                if stop_signal.load(Ordering::Relaxed) {
                    break 'outer;
                }
                if restart_signal.swap(false, Ordering::Relaxed) {
                    continue 'outer;
                }
                if seek_requested.swap(false, Ordering::Relaxed) {
                    let target_ms = seek_target_ms.load(Ordering::Relaxed);
                    if unsafe { seek_source_reader_ms(&reader, target_ms) } {
                        position_ms.store(target_ms, Ordering::Relaxed);
                        finished.store(false, Ordering::Relaxed);
                        wall_anchor = None;
                        force_decode_one_frame = true;
                    } else {
                        seek_requested.store(true, Ordering::Relaxed);
                        continue 'outer;
                    }
                }
                if !is_playing.load(Ordering::Relaxed) && !force_decode_one_frame {
                    wall_anchor = None;
                    thread::sleep(Duration::from_millis(15));
                    continue;
                }

                let mut flags: u32 = 0;
                let mut timestamp_hns: i64 = 0;
                let mut sample: Option<IMFSample> = None;

                let read_ok = unsafe {
                    reader.ReadSample(
                        v_idx,
                        0,
                        None,
                        Some(&mut flags),
                        Some(&mut timestamp_hns),
                        Some(&mut sample),
                    )
                };
                if read_ok.is_err() {
                    break;
                }

                if (flags & (MF_SOURCE_READERF_CURRENTMEDIATYPECHANGED.0 as u32)) != 0 {
                    unsafe {
                        if let Ok(current) = reader.GetCurrentMediaType(v_idx) {
                            let packed = current.GetUINT64(&MF_MT_FRAME_SIZE).unwrap_or(0);
                            width = (packed >> 32) as u32;
                            height = (packed & 0xFFFF_FFFF) as u32;
                            stride = current
                                .GetUINT32(&MF_MT_DEFAULT_STRIDE)
                                .map(|v| v as i32)
                                .unwrap_or((width * 4) as i32);
                            width_out.store(width, Ordering::Relaxed);
                            height_out.store(height, Ordering::Relaxed);
                        }
                    }
                }

                if (flags & eos_or_err) != 0 {
                    finished.store(true, Ordering::Relaxed);
                    is_playing.store(false, Ordering::Relaxed);
                    while !stop_signal.load(Ordering::Relaxed) {
                        if restart_signal.swap(false, Ordering::Relaxed)
                            || seek_requested.load(Ordering::Relaxed)
                        {
                            continue 'outer;
                        }
                        thread::sleep(Duration::from_millis(25));
                    }
                    break 'outer;
                }

                let Some(sample) = sample else {
                    if flags != 0 {
                        continue;
                    }
                    break;
                };

                let frame_ts_ms = (timestamp_hns.max(0) as u64) / 10_000;
                position_ms.store(frame_ts_ms, Ordering::Relaxed);

                if !force_decode_one_frame {
                    // Pace video decoding to real-time presentation timestamp
                    match wall_anchor {
                        None => {
                            wall_anchor = Some(Instant::now());
                            media_anchor_ms = frame_ts_ms;
                        }
                        Some(anchor) => {
                            let media_delta = frame_ts_ms.saturating_sub(media_anchor_ms);
                            let wall_delta = anchor.elapsed().as_millis() as u64;
                            if media_delta > wall_delta {
                                let sleep_ms = (media_delta - wall_delta).min(250);
                                thread::sleep(Duration::from_millis(sleep_ms));
                            }
                        }
                    }
                }
                force_decode_one_frame = false;

                let rgba = unsafe { extract_rgba_from_sample(&sample, width, height, stride) };
                if let Some(rgba) = rgba {
                    let _ = frame_tx.try_send(DecodedVideoFrame {
                        width,
                        height,
                        rgba,
                        timestamp_ms: frame_ts_ms,
                    });
                }
            }
        }
    }

    unsafe fn extract_rgba_from_sample(
        sample: &IMFSample,
        width: u32,
        height: u32,
        stride: i32,
    ) -> Option<Vec<u8>> {
        if width == 0 || height == 0 {
            return None;
        }
        let buffer: IMFMediaBuffer = unsafe { sample.ConvertToContiguousBuffer().ok()? };
        let mut data_ptr: *mut u8 = null_mut();
        let mut cur_len: u32 = 0;
        unsafe { buffer.Lock(&mut data_ptr, None, Some(&mut cur_len)).ok()? };
        if data_ptr.is_null() || cur_len == 0 {
            let _ = unsafe { buffer.Unlock() };
            return None;
        }

        let w = width as usize;
        let h = height as usize;
        let abs_stride = if stride == 0 {
            w * 4
        } else {
            stride.unsigned_abs() as usize
        };
        let bottom_up = stride < 0;

        let src = unsafe { std::slice::from_raw_parts(data_ptr, cur_len as usize) };
        let mut rgba = vec![0u8; w * h * 4];

        for y in 0..h {
            let src_row_idx = if bottom_up { h - 1 - y } else { y };
            let src_row_start = src_row_idx.saturating_mul(abs_stride);
            let dst_row_start = y * w * 4;

            for x in 0..w {
                let s_i = src_row_start + x * 4;
                let d_i = dst_row_start + x * 4;
                if s_i + 3 < src.len() {
                    rgba[d_i] = src[s_i + 2]; // R
                    rgba[d_i + 1] = src[s_i + 1]; // G
                    rgba[d_i + 2] = src[s_i]; // B
                    rgba[d_i + 3] = 255; // A
                }
            }
        }

        let _ = unsafe { buffer.Unlock() };
        Some(rgba)
    }

    impl Drop for WindowsMfVideoSession {
        fn drop(&mut self) {
            self.stop_signal.store(true, Ordering::Relaxed);
            if let Some(ref mut audio) = self.audio_session {
                audio.stop();
            }
        }
    }

    impl VideoSession for WindowsMfVideoSession {
        fn play(&mut self) {
            if self.finished.load(Ordering::Relaxed) {
                self.restart();
                return;
            }
            self.is_playing.store(true, Ordering::Relaxed);
            if let Some(ref mut audio) = self.audio_session {
                audio.play();
            }
        }

        fn pause(&mut self) {
            self.is_playing.store(false, Ordering::Relaxed);
            if let Some(ref mut audio) = self.audio_session {
                audio.pause();
            }
        }

        fn restart(&mut self) {
            self.finished.store(false, Ordering::Relaxed);
            self.is_playing.store(true, Ordering::Relaxed);
            self.position_ms.store(0, Ordering::Relaxed);
            self.restart_signal.store(true, Ordering::Relaxed);
            if let Some(ref mut audio) = self.audio_session {
                audio.stop();
                audio.play();
            }
        }

        fn seek_ms(&mut self, pos_ms: u64) {
            let clamped = match self.duration_ms {
                Some(d) if d > 0 => pos_ms.min(d),
                _ => pos_ms,
            };
            self.finished.store(false, Ordering::Relaxed);
            self.position_ms.store(clamped, Ordering::Relaxed);
            self.seek_target_ms.store(clamped, Ordering::Relaxed);
            self.seek_requested.store(true, Ordering::Relaxed);
            if let Some(ref mut audio) = self.audio_session {
                audio.seek_ms(clamped);
            }
        }

        fn set_volume(&mut self, volume: f32) {
            self.volume = volume.clamp(0.0, 1.5);
            if let Some(ref mut audio) = self.audio_session {
                audio.set_volume(self.volume);
            }
        }

        fn set_muted(&mut self, muted: bool) {
            self.muted = muted;
            if let Some(ref mut audio) = self.audio_session {
                audio.set_muted(muted);
            }
        }

        fn poll_frame(&mut self) -> Option<DecodedVideoFrame> {
            while let Ok(frame) = self.frame_rx.try_recv() {
                self.latest_frame = Some(frame);
            }
            self.latest_frame.clone()
        }

        fn status(&self) -> VideoStatus {
            VideoStatus {
                is_playing: self.is_playing.load(Ordering::Relaxed),
                position_ms: self.position_ms.load(Ordering::Relaxed),
                duration_ms: self.duration_ms,
                width: self.width.load(Ordering::Relaxed),
                height: self.height.load(Ordering::Relaxed),
                volume: self.volume,
                muted: self.muted,
                finished: self.finished.load(Ordering::Relaxed),
                backend_name: "Windows Media Foundation (In-Memory Stream)".to_string(),
            }
        }
    }
}

#[cfg(unix)]
mod unix_ffmpeg {
    use std::fs::File;
    use std::io::{Read, Write};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use super::{
        AudioPlayerBackend, AudioSession, DecodedVideoFrame, RodioAudioBackend, VideoSession,
        VideoStatus,
    };

    const MISSING_FFMPEG_MSG: &str = "FFmpeg ('ffmpeg' and 'ffprobe') is required for in-memory media decoding on Linux/Unix. Install the 'ffmpeg' package and try again.";

    pub(super) enum UnixMediaInput {
        #[cfg(target_os = "linux")]
        MemFd {
            _file: File,
            proc_path: String,
        },
        // shortcut: non-Linux Unix (or Linux without /proc) streams via non-seekable pipe:0; upgrade to shm_open/custom AVIO if non-faststart MP4s are needed on macOS
        StdinPipe(Arc<[u8]>),
    }

    #[cfg(target_os = "linux")]
    fn try_create_memfd(bytes: &[u8]) -> Option<(File, String)> {
        use std::os::fd::{AsRawFd, FromRawFd};

        unsafe extern "C" {
            fn memfd_create(
                name: *const std::ffi::c_char,
                flags: std::ffi::c_uint,
            ) -> std::ffi::c_int;
        }
        const MFD_CLOEXEC: std::ffi::c_uint = 0x0001;

        let fd = unsafe { memfd_create(c"wbak_media".as_ptr(), MFD_CLOEXEC) };
        if fd < 0 {
            return None;
        }
        let mut file = unsafe { File::from_raw_fd(fd) };
        if file.write_all(bytes).is_err() {
            return None;
        }
        let proc_path = format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd());
        std::path::Path::new(&proc_path)
            .exists()
            .then_some((file, proc_path))
    }

    impl UnixMediaInput {
        pub(super) fn new(bytes: Arc<[u8]>) -> Self {
            #[cfg(target_os = "linux")]
            if let Some((_file, proc_path)) = try_create_memfd(&bytes) {
                return Self::MemFd { _file, proc_path };
            }
            Self::StdinPipe(bytes)
        }

        fn input_arg(&self) -> &str {
            match self {
                #[cfg(target_os = "linux")]
                Self::MemFd { proc_path, .. } => proc_path.as_str(),
                Self::StdinPipe(_) => "pipe:0",
            }
        }

        fn is_seekable(&self) -> bool {
            match self {
                #[cfg(target_os = "linux")]
                Self::MemFd { .. } => true,
                Self::StdinPipe(_) => false,
            }
        }

        fn configure_stdin(&self, cmd: &mut Command, is_ffmpeg: bool) {
            if self.is_seekable() {
                if is_ffmpeg {
                    cmd.arg("-nostdin");
                }
                cmd.stdin(Stdio::null());
            } else {
                cmd.stdin(Stdio::piped());
            }
        }

        fn spawn_stdin_feeder(&self, child: &mut Child) {
            if let Self::StdinPipe(bytes) = self
                && let Some(mut stdin) = child.stdin.take()
            {
                let payload = bytes.clone();
                let _ = thread::Builder::new()
                    .name("wbak-media-stdin".to_string())
                    .spawn(move || {
                        let _ = stdin.write_all(&payload);
                    });
            }
        }
    }

    fn map_spawn_err(tool: &str, err: std::io::Error) -> String {
        if err.kind() == std::io::ErrorKind::NotFound {
            MISSING_FFMPEG_MSG.to_string()
        } else {
            format!("Failed launching '{tool}': {err}")
        }
    }

    fn run_ffprobe(
        input: &UnixMediaInput,
        select_stream: &str,
        stream_entries: &str,
    ) -> Result<String, String> {
        let mut cmd = Command::new("ffprobe");
        input.configure_stdin(&mut cmd, false);
        cmd.args([
            "-v",
            "error",
            "-select_streams",
            select_stream,
            "-show_entries",
            stream_entries,
            "-show_entries",
            "format=duration",
            "-of",
            "default=noprint_wrappers=1",
            input.input_arg(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| map_spawn_err("ffprobe", e))?;
        input.spawn_stdin_feeder(&mut child);
        let out = child
            .wait_with_output()
            .map_err(|e| format!("Failed waiting for ffprobe: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if err.is_empty() {
                "ffprobe could not inspect the in-memory media stream".to_string()
            } else {
                format!("ffprobe error: {err}")
            });
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn parse_duration_ms(val: &str) -> Option<u64> {
        let trimmed = val.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("N/A") {
            return None;
        }
        let secs: f64 = trimmed.parse().ok()?;
        (secs.is_finite() && secs > 0.0).then_some((secs * 1000.0).round() as u64)
    }

    fn parse_rational_fps(val: &str) -> Option<f64> {
        let trimmed = val.trim();
        if trimmed.is_empty() || trimmed == "0/0" || trimmed.eq_ignore_ascii_case("N/A") {
            return None;
        }
        let fps = if let Some((n, d)) = trimmed.split_once('/') {
            let num: f64 = n.parse().ok()?;
            let den: f64 = d.parse().ok()?;
            if den <= 0.0 {
                return None;
            }
            num / den
        } else {
            trimmed.parse().ok()?
        };
        (fps.is_finite() && (0.5..=120.0).contains(&fps)).then_some(fps)
    }

    pub(super) fn decode_audio_pcm_in_memory(
        bytes: Arc<[u8]>,
        file_name: &str,
    ) -> Result<(u16, u32, Vec<i16>, Option<u64>), String> {
        let input = UnixMediaInput::new(bytes);
        let probe = run_ffprobe(&input, "a:0", "stream=sample_rate,channels,duration")?;

        let mut sample_rate: Option<u32> = None;
        let mut channels: Option<u16> = None;
        let mut duration_ms: Option<u64> = None;
        for line in probe.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            match k.trim() {
                "sample_rate" if sample_rate.is_none() => {
                    sample_rate = v.trim().parse::<u32>().ok().map(|r| r.clamp(8_000, 96_000));
                }
                "channels" if channels.is_none() => {
                    channels = v.trim().parse::<u16>().ok().map(|c| c.clamp(1, 2));
                }
                "duration" if duration_ms.is_none() => {
                    duration_ms = parse_duration_ms(v);
                }
                _ => {}
            }
        }

        if sample_rate.is_none() && channels.is_none() {
            return Err(format!("No audio stream found in '{file_name}'"));
        }
        let sr = sample_rate.unwrap_or(44_100);
        let ch = channels.unwrap_or(2);

        let mut cmd = Command::new("ffmpeg");
        input.configure_stdin(&mut cmd, true);
        cmd.args(["-v", "error", "-i", input.input_arg()])
            .args([
                "-vn",
                "-sn",
                "-dn",
                "-ac",
                &ch.to_string(),
                "-ar",
                &sr.to_string(),
                "-f",
                "s16le",
                "pipe:1",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| map_spawn_err("ffmpeg", e))?;
        input.spawn_stdin_feeder(&mut child);
        let out = child
            .wait_with_output()
            .map_err(|e| format!("Failed waiting for ffmpeg audio decode: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if err.is_empty() {
                format!("FFmpeg failed decoding audio in '{file_name}'")
            } else {
                format!("FFmpeg audio decode failed: {err}")
            });
        }

        let mut pcm: Vec<i16> = out
            .stdout
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| i16::from_le_bytes([c[0], c[1]]))
            .collect();
        let aligned_len = pcm.len() - (pcm.len() % ch as usize);
        pcm.truncate(aligned_len);
        if pcm.is_empty() {
            return Err(format!("FFmpeg decoded 0 audio samples from '{file_name}'"));
        }
        Ok((ch, sr, pcm, duration_ms))
    }

    fn probe_video_metadata(
        input: &UnixMediaInput,
        file_name: &str,
    ) -> Result<(u32, u32, f64, Option<u64>), String> {
        let probe = run_ffprobe(
            input,
            "v:0",
            "stream=width,height,avg_frame_rate,r_frame_rate,duration",
        )?;

        let mut width: Option<u32> = None;
        let mut height: Option<u32> = None;
        let mut avg_fps: Option<f64> = None;
        let mut r_fps: Option<f64> = None;
        let mut duration_ms: Option<u64> = None;

        for line in probe.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            match k.trim() {
                "width" if width.is_none() => width = v.trim().parse().ok(),
                "height" if height.is_none() => height = v.trim().parse().ok(),
                "avg_frame_rate" if avg_fps.is_none() => avg_fps = parse_rational_fps(v),
                "r_frame_rate" if r_fps.is_none() => r_fps = parse_rational_fps(v),
                "duration" if duration_ms.is_none() => duration_ms = parse_duration_ms(v),
                _ => {}
            }
        }

        let (Some(w), Some(h)) = (width.filter(|&v| v > 0), height.filter(|&v| v > 0)) else {
            return Err(format!("No decodable video stream found in '{file_name}'"));
        };
        let fps = avg_fps.or(r_fps).unwrap_or(30.0).clamp(1.0, 60.0);
        Ok((w, h, fps, duration_ms))
    }

    struct ScopedChild(Child);

    impl Drop for ScopedChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    pub struct UnixFfmpegVideoSession {
        shared_frame: Arc<Mutex<Option<DecodedVideoFrame>>>,
        audio_session: Option<Box<dyn AudioSession>>,
        is_playing: Arc<AtomicBool>,
        stop_signal: Arc<AtomicBool>,
        restart_signal: Arc<AtomicBool>,
        seek_requested: Arc<AtomicBool>,
        seek_target_ms: Arc<AtomicU64>,
        position_ms: Arc<AtomicU64>,
        duration_ms: Option<u64>,
        width: u32,
        height: u32,
        finished: Arc<AtomicBool>,
        volume: f32,
        muted: bool,
    }

    impl UnixFfmpegVideoSession {
        pub fn open(bytes: Arc<[u8]>, file_name: &str) -> Result<Self, String> {
            let input = Arc::new(UnixMediaInput::new(bytes.clone()));
            let (width, height, fps, mut duration_ms) = probe_video_metadata(&input, file_name)?;

            // Open optional synchronized in-memory audio track before starting video worker
            let mut audio_session = RodioAudioBackend.open_memory(bytes, file_name).ok();
            if duration_ms.is_none()
                && let Some(ref mut audio) = audio_session
            {
                duration_ms = audio.status().duration_ms;
            }

            let shared_frame = Arc::new(Mutex::new(None));
            let is_playing = Arc::new(AtomicBool::new(true));
            let stop_signal = Arc::new(AtomicBool::new(false));
            let restart_signal = Arc::new(AtomicBool::new(false));
            let seek_requested = Arc::new(AtomicBool::new(false));
            let seek_target_ms = Arc::new(AtomicU64::new(0));
            let position_ms = Arc::new(AtomicU64::new(0));
            let finished = Arc::new(AtomicBool::new(false));

            let worker_args = (
                input,
                width,
                height,
                fps,
                duration_ms,
                shared_frame.clone(),
                is_playing.clone(),
                stop_signal.clone(),
                restart_signal.clone(),
                seek_requested.clone(),
                seek_target_ms.clone(),
                position_ms.clone(),
                finished.clone(),
            );
            thread::Builder::new()
                .name("wbak-ffmpeg-video".to_string())
                .spawn(move || {
                    let (
                        input,
                        w,
                        h,
                        fps,
                        dur_ms,
                        shared_frame,
                        is_playing,
                        stop_signal,
                        restart_signal,
                        seek_requested,
                        seek_target_ms,
                        position_ms,
                        finished,
                    ) = worker_args;
                    video_worker_loop(
                        &input,
                        w,
                        h,
                        fps,
                        dur_ms,
                        &shared_frame,
                        &is_playing,
                        &stop_signal,
                        &restart_signal,
                        &seek_requested,
                        &seek_target_ms,
                        &position_ms,
                        &finished,
                    );
                })
                .map_err(|e| format!("Failed spawning video decoder thread: {e}"))?;

            Ok(Self {
                shared_frame,
                audio_session,
                is_playing,
                stop_signal,
                restart_signal,
                seek_requested,
                seek_target_ms,
                position_ms,
                duration_ms,
                width,
                height,
                finished,
                volume: 0.85,
                muted: false,
            })
        }
    }

    fn spawn_ffmpeg_video_stream(
        input: &UnixMediaInput,
        effective_seek_ms: u64,
        fps: f64,
    ) -> Result<ScopedChild, String> {
        let mut cmd = Command::new("ffmpeg");
        input.configure_stdin(&mut cmd, true);
        cmd.args(["-v", "error"]);
        let seek_arg = format!("{:.3}", effective_seek_ms as f64 / 1000.0);
        if effective_seek_ms > 0 && input.is_seekable() {
            cmd.args(["-ss", &seek_arg]);
        }
        cmd.args(["-i", input.input_arg()]);
        if effective_seek_ms > 0 && !input.is_seekable() {
            cmd.args(["-ss", &seek_arg]);
        }
        cmd.args([
            "-an",
            "-sn",
            "-dn",
            "-vf",
            &format!("fps={fps:.3},format=rgba"),
            "-f",
            "rawvideo",
            "pipe:1",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

        let mut child = cmd.spawn().map_err(|e| map_spawn_err("ffmpeg", e))?;
        input.spawn_stdin_feeder(&mut child);
        Ok(ScopedChild(child))
    }

    #[allow(clippy::too_many_arguments)]
    fn video_worker_loop(
        input: &UnixMediaInput,
        width: u32,
        height: u32,
        fps: f64,
        duration_ms: Option<u64>,
        shared_frame: &Mutex<Option<DecodedVideoFrame>>,
        is_playing: &AtomicBool,
        stop_signal: &AtomicBool,
        restart_signal: &AtomicBool,
        seek_requested: &AtomicBool,
        seek_target_ms: &AtomicU64,
        position_ms: &AtomicU64,
        finished: &AtomicBool,
    ) {
        let frame_byte_len = (width as usize)
            .saturating_mul(height as usize)
            .saturating_mul(4);
        let mut frame_buf = vec![0u8; frame_byte_len];

        'outer: loop {
            if stop_signal.load(Ordering::Relaxed) {
                break;
            }

            let (start_ms, mut force_decode_one_frame) =
                if seek_requested.swap(false, Ordering::Relaxed) {
                    (seek_target_ms.load(Ordering::Relaxed), true)
                } else {
                    (0, false)
                };

            position_ms.store(start_ms, Ordering::Relaxed);
            finished.store(false, Ordering::Relaxed);

            let effective_seek_ms = match duration_ms {
                Some(d) if d > 50 => start_ms.min(d - 50),
                _ => start_ms,
            };

            let Ok(mut child) = spawn_ffmpeg_video_stream(input, effective_seek_ms, fps) else {
                break;
            };
            let Some(mut stdout) = child.0.stdout.take() else {
                break;
            };

            let mut wall_anchor: Option<Instant> = None;
            let mut media_anchor_ms: u64 = start_ms;
            let mut frame_idx: u64 = 0;

            loop {
                if stop_signal.load(Ordering::Relaxed) {
                    break 'outer;
                }
                if restart_signal.swap(false, Ordering::Relaxed)
                    || seek_requested.load(Ordering::Relaxed)
                {
                    continue 'outer;
                }
                if !is_playing.load(Ordering::Relaxed) && !force_decode_one_frame {
                    wall_anchor = None;
                    thread::sleep(Duration::from_millis(15));
                    continue;
                }

                if stdout.read_exact(&mut frame_buf).is_err() {
                    drop(stdout);
                    drop(child);
                    if frame_idx == 0 && seek_requested.load(Ordering::Relaxed) {
                        continue 'outer;
                    }
                    finished.store(true, Ordering::Relaxed);
                    is_playing.store(false, Ordering::Relaxed);
                    while !stop_signal.load(Ordering::Relaxed) {
                        if restart_signal.swap(false, Ordering::Relaxed)
                            || seek_requested.load(Ordering::Relaxed)
                        {
                            continue 'outer;
                        }
                        thread::sleep(Duration::from_millis(20));
                    }
                    break 'outer;
                }

                let frame_ts_ms =
                    start_ms.saturating_add(((frame_idx as f64 * 1000.0) / fps).round() as u64);
                frame_idx += 1;

                if !force_decode_one_frame {
                    match wall_anchor {
                        None => {
                            wall_anchor = Some(Instant::now());
                            media_anchor_ms = frame_ts_ms;
                        }
                        Some(anchor) => {
                            let media_delta = frame_ts_ms.saturating_sub(media_anchor_ms);
                            loop {
                                if stop_signal.load(Ordering::Relaxed) {
                                    break 'outer;
                                }
                                if restart_signal.swap(false, Ordering::Relaxed)
                                    || seek_requested.load(Ordering::Relaxed)
                                {
                                    continue 'outer;
                                }
                                if !is_playing.load(Ordering::Relaxed) {
                                    wall_anchor = None;
                                    break;
                                }
                                let wall_delta = anchor.elapsed().as_millis() as u64;
                                if media_delta <= wall_delta {
                                    break;
                                }
                                thread::sleep(Duration::from_millis(
                                    (media_delta - wall_delta).min(15),
                                ));
                            }
                            // Hold decoded frame while paused until resumed, sought, restarted, or stopped
                            while !is_playing.load(Ordering::Relaxed) {
                                if stop_signal.load(Ordering::Relaxed) {
                                    break 'outer;
                                }
                                if restart_signal.swap(false, Ordering::Relaxed)
                                    || seek_requested.load(Ordering::Relaxed)
                                {
                                    continue 'outer;
                                }
                                thread::sleep(Duration::from_millis(15));
                            }
                        }
                    }
                }
                force_decode_one_frame = false;

                position_ms.store(frame_ts_ms, Ordering::Relaxed);
                if let Ok(mut guard) = shared_frame.lock() {
                    *guard = Some(DecodedVideoFrame {
                        width,
                        height,
                        rgba: frame_buf.clone(),
                        timestamp_ms: frame_ts_ms,
                    });
                }
            }
        }
    }

    impl Drop for UnixFfmpegVideoSession {
        fn drop(&mut self) {
            self.stop_signal.store(true, Ordering::Relaxed);
            if let Some(ref mut audio) = self.audio_session {
                audio.stop();
            }
        }
    }

    impl VideoSession for UnixFfmpegVideoSession {
        fn play(&mut self) {
            if self.finished.load(Ordering::Relaxed) {
                self.restart();
                return;
            }
            self.is_playing.store(true, Ordering::Relaxed);
            if let Some(ref mut audio) = self.audio_session {
                audio.play();
            }
        }

        fn pause(&mut self) {
            self.is_playing.store(false, Ordering::Relaxed);
            if let Some(ref mut audio) = self.audio_session {
                audio.pause();
            }
        }

        fn restart(&mut self) {
            if let Ok(mut guard) = self.shared_frame.lock() {
                *guard = None;
            }
            self.finished.store(false, Ordering::Relaxed);
            self.is_playing.store(true, Ordering::Relaxed);
            self.position_ms.store(0, Ordering::Relaxed);
            self.restart_signal.store(true, Ordering::Relaxed);
            if let Some(ref mut audio) = self.audio_session {
                audio.stop();
                audio.play();
            }
        }

        fn seek_ms(&mut self, pos_ms: u64) {
            let clamped = match self.duration_ms {
                Some(d) if d > 0 => pos_ms.min(d),
                _ => pos_ms,
            };
            if let Ok(mut guard) = self.shared_frame.lock() {
                *guard = None;
            }
            let currently_playing = self.is_playing.load(Ordering::Relaxed);
            self.finished.store(false, Ordering::Relaxed);
            self.position_ms.store(clamped, Ordering::Relaxed);
            self.seek_target_ms.store(clamped, Ordering::Relaxed);
            self.seek_requested.store(true, Ordering::Relaxed);
            if let Some(ref mut audio) = self.audio_session {
                audio.seek_ms(clamped);
                if currently_playing {
                    audio.play();
                } else {
                    audio.pause();
                }
            }
        }

        fn set_volume(&mut self, volume: f32) {
            self.volume = volume.clamp(0.0, 1.5);
            if let Some(ref mut audio) = self.audio_session {
                audio.set_volume(self.volume);
            }
        }

        fn set_muted(&mut self, muted: bool) {
            self.muted = muted;
            if let Some(ref mut audio) = self.audio_session {
                audio.set_muted(muted);
            }
        }

        fn poll_frame(&mut self) -> Option<DecodedVideoFrame> {
            self.shared_frame.lock().ok().and_then(|mut g| g.take())
        }

        fn status(&self) -> VideoStatus {
            VideoStatus {
                is_playing: self.is_playing.load(Ordering::Relaxed),
                position_ms: self.position_ms.load(Ordering::Relaxed),
                duration_ms: self.duration_ms,
                width: self.width,
                height: self.height,
                volume: self.volume,
                muted: self.muted,
                finished: self.finished.load(Ordering::Relaxed),
                backend_name: "FFmpeg (In-Memory Stream)".to_string(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    #[cfg(target_os = "windows")]
    use windows::Win32::Media::MediaFoundation::{
        IMFAttributes, IMFByteStream, IMFMediaBuffer, IMFMediaType, IMFSample, IMFSinkWriter,
        MF_BYTESTREAM_CONTENT_TYPE, MF_BYTESTREAM_ORIGIN_NAME, MF_MT_AVG_BITRATE, MF_MT_FRAME_RATE,
        MF_MT_FRAME_SIZE, MF_MT_INTERLACE_MODE, MF_MT_MAJOR_TYPE, MF_MT_PIXEL_ASPECT_RATIO,
        MF_MT_SUBTYPE, MF_READWRITE_ENABLE_HARDWARE_TRANSFORMS, MF_TRANSCODE_CONTAINERTYPE,
        MFCreateAttributes, MFCreateMFByteStreamOnStream, MFCreateMediaType, MFCreateMemoryBuffer,
        MFCreateSample, MFCreateSinkWriterFromURL, MFMediaType_Video, MFSTARTUP_FULL, MFStartup,
        MFTranscodeContainerType_MPEG4, MFVideoFormat_H264, MFVideoFormat_RGB32,
        MFVideoInterlace_Progressive,
    };
    #[cfg(target_os = "windows")]
    use windows::Win32::System::Com::{
        COINIT_APARTMENTTHREADED, COINIT_MULTITHREADED, CoInitializeEx, IStream, STATFLAG_NONAME,
        STREAM_SEEK_SET,
    };
    #[cfg(target_os = "windows")]
    use windows::Win32::UI::Shell::SHCreateMemStream;
    #[cfg(target_os = "windows")]
    use windows::core::{HSTRING, Interface};

    #[cfg(target_os = "windows")]
    use super::{AudioPlayerBackend, RodioAudioBackend};
    use super::{ImageDecoderBackend, StandardImageBackend};
    #[cfg(any(target_os = "windows", unix))]
    use super::{PlatformVideoBackend, VideoDecoderBackend};

    #[test]
    fn test_cross_platform_wav_and_image_decode_in_memory() {
        let wav = make_test_wav();
        let track = super::decode_audio_track_in_memory(Arc::from(wav), "test.wav")
            .expect("Expected WAV audio decode in memory to succeed");
        assert_eq!(track.channels, 1);
        assert_eq!(track.sample_rate, 8000);
        assert_eq!(track.samples.len(), 800);

        // Minimal valid 1x1 RGB PNG
        let mut png_bytes = Vec::new();
        let img = image::RgbaImage::from_pixel(1, 1, image::Rgba([10, 20, 30, 255]));
        image::DynamicImage::ImageRgba8(img)
            .write_to(
                &mut std::io::Cursor::new(&mut png_bytes),
                image::ImageFormat::Png,
            )
            .unwrap();
        let decoded = StandardImageBackend
            .decode(&png_bytes, "pixel.png")
            .unwrap();
        assert_eq!(decoded.frames.len(), 1);
        assert_eq!(decoded.frames[0].width, 1);
        assert_eq!(decoded.frames[0].height, 1);
    }

    #[cfg(unix)]
    #[test]
    fn test_unix_ffmpeg_in_memory_audio_and_video() {
        use std::io::Read as _;
        use std::process::Command;

        fn generate_in_memory_media(args: &[&str], piped_out_args: &[&str]) -> Arc<[u8]> {
            #[cfg(target_os = "linux")]
            {
                use std::io::{Seek, SeekFrom};
                use std::os::fd::{AsRawFd, FromRawFd};

                unsafe extern "C" {
                    fn memfd_create(
                        name: *const std::ffi::c_char,
                        flags: std::ffi::c_uint,
                    ) -> std::ffi::c_int;
                }
                const MFD_CLOEXEC: std::ffi::c_uint = 0x0001;
                let fd = unsafe { memfd_create(c"wbak_test_gen".as_ptr(), MFD_CLOEXEC) };
                if fd >= 0 {
                    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
                    let out_path = format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd());
                    let out = Command::new("ffmpeg")
                        .args(["-y", "-v", "error"])
                        .args(args)
                        .arg(&out_path)
                        .output()
                        .expect("ffmpeg must be installed to run Unix media tests");
                    assert!(
                        out.status.success(),
                        "ffmpeg test generation failed: {}",
                        String::from_utf8_lossy(&out.stderr)
                    );
                    file.seek(SeekFrom::Start(0)).unwrap();
                    let mut buf = Vec::new();
                    file.read_to_end(&mut buf).unwrap();
                    return Arc::from(buf);
                }
            }
            let out = Command::new("ffmpeg")
                .args(["-y", "-v", "error"])
                .args(args)
                .args(piped_out_args)
                .arg("pipe:1")
                .output()
                .expect("ffmpeg must be installed to run Unix media tests");
            assert!(
                out.status.success(),
                "ffmpeg piped test generation failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            Arc::from(out.stdout)
        }

        // 1. Verify in-memory AAC/M4A audio decoding (Symphonia lacks AAC -> exercises FFmpeg fallback)
        let m4a_bytes = generate_in_memory_media(
            &[
                "-f",
                "lavfi",
                "-i",
                "sine=frequency=440:sample_rate=44100:duration=0.4",
                "-c:a",
                "aac",
                "-f",
                "ipod",
            ],
            &["-movflags", "frag_keyframe+empty_moov"],
        );
        let m4a_track = super::decode_audio_track_in_memory(m4a_bytes, "tone.m4a")
            .expect("Expected in-memory M4A/AAC decode via FFmpeg to succeed");
        assert!(m4a_track.duration_ms >= 300);
        assert!(!m4a_track.samples.is_empty());
        assert!(
            m4a_track.backend_name.contains("FFmpeg"),
            "unexpected audio backend: {}",
            m4a_track.backend_name
        );

        // 2. Verify MP4 video + AAC audio track decoding, RGBA frame playback, pause, seek while paused, and restart
        let mp4_bytes = generate_in_memory_media(
            &[
                "-f",
                "lavfi",
                "-i",
                "testsrc=size=96x64:rate=15:duration=1.0",
                "-f",
                "lavfi",
                "-i",
                "sine=frequency=440:sample_rate=44100:duration=1.0",
                "-c:v",
                "libx264",
                "-pix_fmt",
                "yuv420p",
                "-c:a",
                "aac",
                "-f",
                "mp4",
            ],
            &["-movflags", "frag_keyframe+empty_moov"],
        );

        let mp4_audio = super::decode_audio_track_in_memory(mp4_bytes.clone(), "clip.mp4")
            .expect("Expected audio track extraction from MP4 container in memory");
        assert!(mp4_audio.duration_ms >= 900);

        let mut session = PlatformVideoBackend
            .open_memory(mp4_bytes, "clip.mp4")
            .expect("PlatformVideoBackend.open_memory failed on Linux/Unix");
        let st = session.status();
        assert_eq!(st.width, 96);
        assert_eq!(st.height, 64);
        assert!(st.duration_ms.unwrap_or(0) >= 900);

        let mut initial_frame = None;
        for _ in 0..100 {
            if let Some(f) = session.poll_frame() {
                initial_frame = Some(f);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let f = initial_frame.expect("Expected at least one decoded RGBA video frame from MP4");
        assert_eq!(f.width, 96);
        assert_eq!(f.height, 64);
        assert_eq!(f.rgba.len(), 96 * 64 * 4);

        // Seek while paused must decode and expose the target frame
        session.pause();
        session.seek_ms(500);
        let mut after_seek = None;
        for _ in 0..100 {
            if let Some(f) = session.poll_frame() {
                after_seek = Some(f);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let sought = after_seek.expect("Expected video frame after seeking while paused");
        assert!(sought.timestamp_ms >= 400);
        assert!(!session.status().is_playing);

        // Restart resumes playback from the start
        session.restart();
        assert!(session.status().is_playing);
        let mut after_restart = None;
        for _ in 0..100 {
            if let Some(f) = session.poll_frame() {
                after_restart = Some(f);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(
            after_restart.is_some(),
            "Expected video frame after restart()"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_sta_thread_audio_and_video() {
        unsafe {
            let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            println!("STA CoInitializeEx hr = {hr:?}");
        }

        let wav = make_test_wav();
        let mf_res = super::decode_audio_track_in_memory(Arc::from(wav), "test.wav");
        assert!(
            mf_res.is_ok(),
            "Expected WAV audio decode in memory to succeed"
        );
        let track = mf_res.unwrap();
        assert_eq!(track.channels, 1);
        assert_eq!(track.sample_rate, 8000);
        assert_eq!(track.samples.len(), 800);

        // Verify that passing an MP4 container to RodioAudioBackend never panics (even when
        // Symphonia's ReadSeekSource would have triggered a SeekError panic).
        let mp4_bytes = make_test_mp4();
        println!("Generated MP4 bytes: {} B", mp4_bytes.len());
        let _ = RodioAudioBackend.open_memory(Arc::from(mp4_bytes.clone()), "sample.mp4");

        let video_res = PlatformVideoBackend.open_memory(Arc::from(mp4_bytes), "sample.mp4");
        match video_res {
            Ok(mut session) => {
                let mut got_frame = None;
                for _ in 0..80 {
                    if let Some(f) = session.poll_frame() {
                        got_frame = Some(f);
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                let f = got_frame.expect("Expected at least one decoded video frame from MP4");
                println!(
                    "Decoded MP4 frame: {}x{} ({} bytes RGBA)",
                    f.width,
                    f.height,
                    f.rgba.len()
                );
                assert_eq!(f.width, 64);
                assert_eq!(f.height, 64);

                // Test seeking video while paused
                session.pause();
                session.seek_ms(66);
                std::thread::sleep(std::time::Duration::from_millis(60));
                let after_seek = session.poll_frame();
                assert!(
                    after_seek.is_some(),
                    "Expected video frame after seeking while paused"
                );
            }
            Err(e) => panic!("PlatformVideoBackend.open_memory failed: {e}"),
        }
    }

    fn make_test_wav() -> Vec<u8> {
        let sample_rate = 8000u32;
        let num_samples = 800u32; // 0.1s
        let data_size = num_samples * 2;
        let mut buf = Vec::new();
        buf.extend_from_slice(b"RIFF");
        buf.extend_from_slice(&(36 + data_size).to_le_bytes());
        buf.extend_from_slice(b"WAVEfmt ");
        buf.extend_from_slice(&16u32.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes()); // PCM
        buf.extend_from_slice(&1u16.to_le_bytes()); // 1 channel
        buf.extend_from_slice(&sample_rate.to_le_bytes());
        buf.extend_from_slice(&(sample_rate * 2).to_le_bytes());
        buf.extend_from_slice(&2u16.to_le_bytes());
        buf.extend_from_slice(&16u16.to_le_bytes());
        buf.extend_from_slice(b"data");
        buf.extend_from_slice(&data_size.to_le_bytes());
        for i in 0..num_samples {
            let sample = ((i as f32 * 0.1).sin() * 4000.0) as i16;
            buf.extend_from_slice(&sample.to_le_bytes());
        }
        buf
    }

    #[cfg(target_os = "windows")]
    fn make_test_mp4() -> Vec<u8> {
        std::thread::spawn(|| unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            MFStartup(super::win_mf::MF_VERSION_COMBINED, MFSTARTUP_FULL).unwrap();

            let mem_stream: IStream = SHCreateMemStream(None).unwrap();
            let byte_stream: IMFByteStream = MFCreateMFByteStreamOnStream(&mem_stream).unwrap();
            if let Ok(bs_attrs) = byte_stream.cast::<IMFAttributes>() {
                let _ =
                    bs_attrs.SetString(&MF_BYTESTREAM_ORIGIN_NAME, &HSTRING::from("sample.mp4"));
                let _ =
                    bs_attrs.SetString(&MF_BYTESTREAM_CONTENT_TYPE, &HSTRING::from("video/mp4"));
            }

            let mut sw_attrs: Option<IMFAttributes> = None;
            MFCreateAttributes(&mut sw_attrs, 2).unwrap();
            if let Some(ref a) = sw_attrs {
                let _ = a.SetGUID(&MF_TRANSCODE_CONTAINERTYPE, &MFTranscodeContainerType_MPEG4);
                let _ = a.SetUINT32(&MF_READWRITE_ENABLE_HARDWARE_TRANSFORMS, 1);
            }

            let writer: IMFSinkWriter =
                MFCreateSinkWriterFromURL(&HSTRING::from(".mp4"), &byte_stream, sw_attrs.as_ref())
                    .unwrap();

            let width = 64u32;
            let height = 64u32;
            let frame_size = ((width as u64) << 32) | (height as u64);
            let fps_packed = (30u64 << 32) | 1u64;
            let par_packed = (1u64 << 32) | 1u64;

            let out_type: IMFMediaType = MFCreateMediaType().unwrap();
            out_type
                .SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
                .unwrap();
            out_type
                .SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_H264)
                .unwrap();
            out_type.SetUINT32(&MF_MT_AVG_BITRATE, 400_000).unwrap();
            out_type
                .SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)
                .unwrap();
            out_type.SetUINT64(&MF_MT_FRAME_SIZE, frame_size).unwrap();
            out_type.SetUINT64(&MF_MT_FRAME_RATE, fps_packed).unwrap();
            out_type
                .SetUINT64(&MF_MT_PIXEL_ASPECT_RATIO, par_packed)
                .unwrap();

            let stream_index = writer.AddStream(&out_type).unwrap();

            let in_type: IMFMediaType = MFCreateMediaType().unwrap();
            in_type
                .SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
                .unwrap();
            in_type
                .SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_RGB32)
                .unwrap();
            in_type
                .SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)
                .unwrap();
            in_type.SetUINT64(&MF_MT_FRAME_SIZE, frame_size).unwrap();
            in_type.SetUINT64(&MF_MT_FRAME_RATE, fps_packed).unwrap();
            in_type
                .SetUINT64(&MF_MT_PIXEL_ASPECT_RATIO, par_packed)
                .unwrap();

            writer
                .SetInputMediaType(stream_index, &in_type, None)
                .unwrap();
            writer.BeginWriting().unwrap();

            let frame_bytes = width * height * 4;
            let dur_hns = 333_333i64;
            for i in 0..5i64 {
                let buf: IMFMediaBuffer = MFCreateMemoryBuffer(frame_bytes).unwrap();
                let mut ptr = std::ptr::null_mut();
                buf.Lock(&mut ptr, None, None).unwrap();
                let slice = std::slice::from_raw_parts_mut(ptr, frame_bytes as usize);
                for px in slice.as_chunks_mut::<4>().0 {
                    px[0] = 40;
                    px[1] = 120;
                    px[2] = 220;
                    px[3] = 255;
                }
                buf.Unlock().unwrap();
                buf.SetCurrentLength(frame_bytes).unwrap();

                let sample: IMFSample = MFCreateSample().unwrap();
                sample.AddBuffer(&buf).unwrap();
                sample.SetSampleTime(i * dur_hns).unwrap();
                sample.SetSampleDuration(dur_hns).unwrap();
                writer.WriteSample(stream_index, &sample).unwrap();
            }

            writer.Finalize().unwrap();

            let mut stat = std::mem::zeroed();
            mem_stream.Stat(&mut stat, STATFLAG_NONAME).unwrap();
            let total_len = stat.cbSize as usize;
            mem_stream.Seek(0, STREAM_SEEK_SET, None).unwrap();
            let mut out = vec![0u8; total_len];
            let mut read = 0u32;
            let _ = mem_stream.Read(
                out.as_mut_ptr() as *mut _,
                total_len as u32,
                Some(&mut read),
            );
            out
        })
        .join()
        .unwrap()
    }
}
