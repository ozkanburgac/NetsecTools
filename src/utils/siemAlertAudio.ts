// Synthesized Web Audio chime engine for incoming Critical/High SIEM alerts.
// Handles browser autoplay policies safely via user-gesture unlock & explicit ctx.resume().

let sharedCtx: AudioContext | null = null;
let unlockBound = false;

function getAudioContext(): AudioContext | null {
  if (typeof window === 'undefined') return null;
  const AudioCtx = window.AudioContext || (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
  if (!AudioCtx) return null;
  if (!sharedCtx) {
    sharedCtx = new AudioCtx();
  }
  return sharedCtx;
}

export function bindSiemAudioUnlock(onStateChange?: (unlocked: boolean) => void): () => void {
  if (typeof window === 'undefined') return () => {};
  const unlock = async () => {
    const ctx = getAudioContext();
    if (!ctx) return;
    if (ctx.state === 'suspended') {
      try {
        await ctx.resume();
      } catch {
        // ignore if gesture wasn't sufficient
      }
    }
    onStateChange?.(ctx.state === 'running');
  };

  if (!unlockBound) {
    unlockBound = true;
    window.addEventListener('pointerdown', unlock, { passive: true });
    window.addEventListener('keydown', unlock, { passive: true });
    window.addEventListener('touchstart', unlock, { passive: true });
  }

  return () => {
    // keep singleton unlock active across re-renders
  };
}

export function isSiemAudioUnlocked(): boolean {
  return sharedCtx?.state === 'running';
}

export async function armSiemAlertAudio(): Promise<boolean> {
  const ctx = getAudioContext();
  if (!ctx) return false;
  if (ctx.state === 'suspended') {
    try {
      await ctx.resume();
    } catch {
      return false;
    }
  }
  return ctx.state === 'running';
}

export async function playSiemAlertChime(severity: 'Critical' | 'High'): Promise<boolean> {
  const ctx = getAudioContext();
  if (!ctx) return false;

  if (ctx.state === 'suspended') {
    try {
      await ctx.resume();
    } catch {
      return false;
    }
  }
  if (ctx.state !== 'running') return false;

  const now = ctx.currentTime;
  const notes =
    severity === 'Critical'
      ? [
          { freq: 880, start: 0, dur: 0.14, peak: 0.11 },
          { freq: 1174.66, start: 0.16, dur: 0.18, peak: 0.12 },
        ]
      : [{ freq: 740, start: 0, dur: 0.16, peak: 0.08 }];

  for (const n of notes) {
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = severity === 'Critical' ? 'triangle' : 'sine';
    osc.frequency.setValueAtTime(n.freq, now + n.start);

    gain.gain.setValueAtTime(0.0001, now + n.start);
    gain.gain.exponentialRampToValueAtTime(n.peak, now + n.start + 0.015);
    gain.gain.exponentialRampToValueAtTime(0.0001, now + n.start + n.dur);

    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start(now + n.start);
    osc.stop(now + n.start + n.dur + 0.02);
  }

  return true;
}
