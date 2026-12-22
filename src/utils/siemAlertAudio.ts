// Shared Web Audio API chime synthesizer for high-severity SIEM alerts.
// Handles browser autoplay unlocking on first user gesture and awaits AudioContext.resume()
// before scheduling oscillator envelopes so chimes never silently clip or drop.

type AudioStateListener = (state: 'ready' | 'suspended' | 'unsupported') => void;

let sharedAudioCtx: AudioContext | null = null;
let unlockBound = false;
const stateListeners = new Set<AudioStateListener>();

function getAudioContextConstructor(): typeof AudioContext | null {
  if (typeof window === 'undefined') return null;
  const ctor =
    window.AudioContext ||
    (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
  return ctor ?? null;
}

function notifyState(): void {
  const current = getSiemAudioState();
  for (const fn of stateListeners) {
    try {
      fn(current);
    } catch {
      // ignore listener errors
    }
  }
}

export function getSiemAudioState(): 'ready' | 'suspended' | 'unsupported' {
  if (!getAudioContextConstructor()) return 'unsupported';
  if (!sharedAudioCtx) return 'suspended';
  return sharedAudioCtx.state === 'running' ? 'ready' : 'suspended';
}

export function subscribeSiemAudioState(listener: AudioStateListener): () => void {
  stateListeners.add(listener);
  listener(getSiemAudioState());
  return () => {
    stateListeners.delete(listener);
  };
}

export async function unlockSiemAudioContext(): Promise<AudioContext | null> {
  const AudioCtx = getAudioContextConstructor();
  if (!AudioCtx) return null;

  try {
    if (!sharedAudioCtx || sharedAudioCtx.state === 'closed') {
      sharedAudioCtx = new AudioCtx();
      sharedAudioCtx.onstatechange = () => notifyState();
    }
    if (sharedAudioCtx.state === 'suspended') {
      await sharedAudioCtx.resume();
    }
    notifyState();
    return sharedAudioCtx;
  } catch {
    notifyState();
    return sharedAudioCtx;
  }
}

export function bindGlobalAudioUnlock(): () => void {
  if (typeof window === 'undefined' || unlockBound) return () => {};
  unlockBound = true;

  const handleGesture = () => {
    void unlockSiemAudioContext().then((ctx) => {
      if (ctx && ctx.state === 'running') {
        cleanup();
      }
    });
  };

  const cleanup = () => {
    window.removeEventListener('pointerdown', handleGesture, true);
    window.removeEventListener('keydown', handleGesture, true);
    window.removeEventListener('touchstart', handleGesture, true);
    unlockBound = false;
  };

  window.addEventListener('pointerdown', handleGesture, { capture: true, passive: true });
  window.addEventListener('keydown', handleGesture, { capture: true, passive: true });
  window.addEventListener('touchstart', handleGesture, { capture: true, passive: true });

  return cleanup;
}

export async function playSiemAlertChime(
  severity: 'Critical' | 'High'
): Promise<{ played: boolean; blocked: boolean }> {
  const ctx = await unlockSiemAudioContext();
  if (!ctx) return { played: false, blocked: false };

  if (ctx.state !== 'running') {
    return { played: false, blocked: true };
  }

  try {
    const startAt = ctx.currentTime + 0.015;
    const masterGain = ctx.createGain();
    masterGain.gain.setValueAtTime(1, startAt);
    masterGain.connect(ctx.destination);

    // Layered harmonic notes: crisp and clearly audible yet refined for SOC desks
    const tones =
      severity === 'Critical'
        ? [
            { freq: 880, overtone: 1320, offset: 0, dur: 0.16, peak: 0.22, type: 'triangle' as OscillatorType },
            { freq: 1174.66, overtone: 1760, offset: 0.17, dur: 0.26, peak: 0.24, type: 'triangle' as OscillatorType },
          ]
        : [
            { freq: 659.25, overtone: 987.77, offset: 0, dur: 0.14, peak: 0.17, type: 'sine' as OscillatorType },
            { freq: 783.99, overtone: 1174.66, offset: 0.14, dur: 0.2, peak: 0.19, type: 'sine' as OscillatorType },
          ];

    for (const tone of tones) {
      const t0 = startAt + tone.offset;
      const tEnd = t0 + tone.dur;

      // Fundamental
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = tone.type;
      osc.frequency.setValueAtTime(tone.freq, t0);
      gain.gain.setValueAtTime(0.0001, t0);
      gain.gain.exponentialRampToValueAtTime(tone.peak, t0 + 0.018);
      gain.gain.exponentialRampToValueAtTime(0.0001, tEnd);
      osc.connect(gain);
      gain.connect(masterGain);
      osc.start(t0);
      osc.stop(tEnd + 0.02);

      // Subtle harmonic shimmer
      const harmonic = ctx.createOscillator();
      const hGain = ctx.createGain();
      harmonic.type = 'sine';
      harmonic.frequency.setValueAtTime(tone.overtone, t0);
      hGain.gain.setValueAtTime(0.0001, t0);
      hGain.gain.exponentialRampToValueAtTime(tone.peak * 0.28, t0 + 0.018);
      hGain.gain.exponentialRampToValueAtTime(0.0001, tEnd);
      harmonic.connect(hGain);
      hGain.connect(masterGain);
      harmonic.start(t0);
      harmonic.stop(tEnd + 0.02);
    }

    return { played: true, blocked: false };
  } catch {
    return { played: false, blocked: true };
  }
}
