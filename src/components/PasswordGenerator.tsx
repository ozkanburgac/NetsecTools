import { useState, useEffect } from 'react';
import { Key, Copy, Check, RefreshCw } from 'lucide-react';

export default function PasswordGenerator() {
  const [password, setPassword] = useState('');
  const [length, setLength] = useState(16);
  const [uppercase, setUppercase] = useState(true);
  const [lowercase, setLowercase] = useState(true);
  const [numbers, setNumbers] = useState(true);
  const [special, setSpecial] = useState(true);
  const [copied, setCopied] = useState(false);

  const generatePassword = () => {
    let charset = '';
    if (uppercase) charset += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    if (lowercase) charset += 'abcdefghijklmnopqrstuvwxyz';
    if (numbers) charset += '0123456789';
    if (special) charset += '!@#$%^&*()_+~`|}{[]:;?><,./-=';

    if (!charset) {
      setPassword('');
      return;
    }

    let newPassword = '';
    const requiredChars = [];
    
    const getRandomInt = (max: number) => {
      const array = new Uint32Array(1);
      crypto.getRandomValues(array);
      return array[0] % max;
    };

    if (uppercase) requiredChars.push('ABCDEFGHIJKLMNOPQRSTUVWXYZ'[getRandomInt(26)]);
    if (lowercase) requiredChars.push('abcdefghijklmnopqrstuvwxyz'[getRandomInt(26)]);
    if (numbers) requiredChars.push('0123456789'[getRandomInt(10)]);
    if (special) requiredChars.push('!@#$%^&*()_+~`|}{[]:;?><,./-='[getRandomInt(29)]);

    for (let i = 0; i < requiredChars.length; i++) {
      newPassword += requiredChars[i];
    }

    for (let i = requiredChars.length; i < length; i++) {
      newPassword += charset[getRandomInt(charset.length)];
    }

    // Shuffle the password using Fisher-Yates
    const passwordArray = newPassword.split('');
    for (let i = passwordArray.length - 1; i > 0; i--) {
      const j = getRandomInt(i + 1);
      [passwordArray[i], passwordArray[j]] = [passwordArray[j], passwordArray[i]];
    }
    newPassword = passwordArray.join('');
    
    // Trim if length is less than requiredChars (edge case)
    setPassword(newPassword.substring(0, length));
    setCopied(false);
  };

  useEffect(() => {
    generatePassword();
  }, [length, uppercase, lowercase, numbers, special]);

  const copyToClipboard = () => {
    if (!password) return;
    navigator.clipboard.writeText(password);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const calculateStrength = (pwd: string) => {
    if (!pwd) return 0;
    let score = 0;
    if (pwd.length > 8) score += 1;
    if (pwd.length > 12) score += 1;
    if (/[A-Z]/.test(pwd)) score += 1;
    if (/[a-z]/.test(pwd)) score += 1;
    if (/[0-9]/.test(pwd)) score += 1;
    if (/[^A-Za-z0-9]/.test(pwd)) score += 1;
    return Math.min(score, 5);
  };

  const strength = calculateStrength(password);
  const strengthColor = ['bg-red-500', 'bg-red-400', 'bg-yellow-500', 'bg-emerald-400', 'bg-emerald-500', 'bg-emerald-600'][strength];
  const strengthText = ['Very Weak', 'Weak', 'Fair', 'Good', 'Strong', 'Very Strong'][strength];

  return (
    <div className="space-y-6 max-w-2xl mx-auto">
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-2xl p-6">
        <h3 className="text-lg font-medium mb-6 flex items-center gap-2">
          <Key size={20} className="text-emerald-600 dark:text-emerald-500" />
          Secure Password Generator
        </h3>
        
        {/* Password Display */}
        <div className="relative mb-2">
          <div className="bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 rounded-xl p-4 pr-24 flex items-center min-h-[4rem] break-all">
            <span className={`font-mono text-xl ${password ? 'text-emerald-600 dark:text-emerald-400' : 'text-zinc-400 dark:text-zinc-600'}`}>
              {password || 'Select at least one option'}
            </span>
          </div>
          
          {/* Toast Notification */}
          {copied && (
            <div className="absolute -top-10 right-0 bg-zinc-800 text-white text-xs px-3 py-1.5 rounded-lg shadow-lg animate-in fade-in slide-in-from-bottom-2 duration-200">
              Copied to clipboard!
            </div>
          )}

          <div className="absolute right-2 top-1/2 -translate-y-1/2 flex gap-2">
            <button
              onClick={generatePassword}
              className="p-2 text-zinc-400 dark:text-zinc-600 dark:text-zinc-400 hover:text-emerald-600 dark:text-emerald-400 hover:bg-zinc-100 dark:bg-zinc-800 rounded-lg transition-colors"
              title="Generate new password"
            >
              <RefreshCw size={20} />
            </button>
            <button
              onClick={copyToClipboard}
              disabled={!password}
              className="p-2 text-zinc-400 dark:text-zinc-600 dark:text-zinc-400 hover:text-emerald-600 dark:text-emerald-400 hover:bg-zinc-100 dark:bg-zinc-800 rounded-lg transition-colors disabled:opacity-50 disabled:hover:bg-transparent disabled:hover:text-zinc-400 dark:text-zinc-600 dark:text-zinc-400"
              title="Copy to clipboard"
            >
              {copied ? <Check size={20} className="text-emerald-600 dark:text-emerald-500" /> : <Copy size={20} />}
            </button>
          </div>
        </div>

        {/* Strength Meter */}
        <div className="mb-8 flex items-center gap-3">
           <div className="flex-1 h-1.5 bg-zinc-100 dark:bg-zinc-800 rounded-full overflow-hidden">
             <div className={`h-full transition-all duration-300 ${strengthColor}`} style={{ width: `${(strength / 5) * 100}%` }}></div>
           </div>
           <span className="text-xs font-medium text-zinc-400 dark:text-zinc-600 dark:text-zinc-400 w-20 text-right">{strengthText}</span>
        </div>

        {/* Controls */}
        <div className="space-y-6">
          {/* Length Slider */}
          <div>
            <div className="flex justify-between items-center mb-4">
              <label className="text-sm font-medium text-zinc-700 dark:text-zinc-300">Password Length</label>
              <span className="text-emerald-600 dark:text-emerald-400 font-mono bg-emerald-500/10 px-3 py-1 rounded-lg text-sm">
                {length}
              </span>
            </div>
            <input
              type="range"
              min="4"
              max="64"
              value={length}
              onChange={(e) => setLength(parseInt(e.target.value))}
              className="w-full h-2 bg-zinc-100 dark:bg-zinc-800 rounded-lg appearance-none cursor-pointer accent-emerald-500"
            />
          </div>

          {/* Options Grid */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-4 border-t border-zinc-200 dark:border-zinc-800">
            <label className="flex items-center gap-3 cursor-pointer group">
              <div className="relative flex items-center justify-center">
                <input
                  type="checkbox"
                  checked={uppercase}
                  onChange={(e) => setUppercase(e.target.checked)}
                  className="peer appearance-none w-5 h-5 border border-zinc-300 dark:border-zinc-700 rounded bg-zinc-50 dark:bg-zinc-950 checked:bg-emerald-500 checked:border-emerald-500 transition-colors cursor-pointer"
                />
                <Check size={14} className="absolute text-white dark:text-zinc-950 opacity-0 peer-checked:opacity-100 pointer-events-none" />
              </div>
              <span className="text-sm text-zinc-700 dark:text-zinc-300 group-hover:text-zinc-900 dark:text-zinc-100 transition-colors">Uppercase (A-Z)</span>
            </label>

            <label className="flex items-center gap-3 cursor-pointer group">
              <div className="relative flex items-center justify-center">
                <input
                  type="checkbox"
                  checked={lowercase}
                  onChange={(e) => setLowercase(e.target.checked)}
                  className="peer appearance-none w-5 h-5 border border-zinc-300 dark:border-zinc-700 rounded bg-zinc-50 dark:bg-zinc-950 checked:bg-emerald-500 checked:border-emerald-500 transition-colors cursor-pointer"
                />
                <Check size={14} className="absolute text-white dark:text-zinc-950 opacity-0 peer-checked:opacity-100 pointer-events-none" />
              </div>
              <span className="text-sm text-zinc-700 dark:text-zinc-300 group-hover:text-zinc-900 dark:text-zinc-100 transition-colors">Lowercase (a-z)</span>
            </label>

            <label className="flex items-center gap-3 cursor-pointer group">
              <div className="relative flex items-center justify-center">
                <input
                  type="checkbox"
                  checked={numbers}
                  onChange={(e) => setNumbers(e.target.checked)}
                  className="peer appearance-none w-5 h-5 border border-zinc-300 dark:border-zinc-700 rounded bg-zinc-50 dark:bg-zinc-950 checked:bg-emerald-500 checked:border-emerald-500 transition-colors cursor-pointer"
                />
                <Check size={14} className="absolute text-white dark:text-zinc-950 opacity-0 peer-checked:opacity-100 pointer-events-none" />
              </div>
              <span className="text-sm text-zinc-700 dark:text-zinc-300 group-hover:text-zinc-900 dark:text-zinc-100 transition-colors">Numbers (0-9)</span>
            </label>

            <label className="flex items-center gap-3 cursor-pointer group">
              <div className="relative flex items-center justify-center">
                <input
                  type="checkbox"
                  checked={special}
                  onChange={(e) => setSpecial(e.target.checked)}
                  className="peer appearance-none w-5 h-5 border border-zinc-300 dark:border-zinc-700 rounded bg-zinc-50 dark:bg-zinc-950 checked:bg-emerald-500 checked:border-emerald-500 transition-colors cursor-pointer"
                />
                <Check size={14} className="absolute text-white dark:text-zinc-950 opacity-0 peer-checked:opacity-100 pointer-events-none" />
              </div>
              <span className="text-sm text-zinc-700 dark:text-zinc-300 group-hover:text-zinc-900 dark:text-zinc-100 transition-colors">Special Characters (!@#$...)</span>
            </label>
          </div>
        </div>
      </div>
    </div>
  );
}
