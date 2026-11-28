import fs from 'fs';
import path from 'path';

const replacements = [
  { from: /bg-zinc-950/g, to: 'bg-zinc-50 dark:bg-zinc-950' },
  { from: /bg-zinc-900/g, to: 'bg-white dark:bg-zinc-900' },
  { from: /border-zinc-800/g, to: 'border-zinc-200 dark:border-zinc-800' },
  { from: /border-zinc-700/g, to: 'border-zinc-300 dark:border-zinc-700' },
  { from: /text-zinc-100/g, to: 'text-zinc-900 dark:text-zinc-100' },
  { from: /text-zinc-200/g, to: 'text-zinc-800 dark:text-zinc-200' },
  { from: /text-zinc-300/g, to: 'text-zinc-700 dark:text-zinc-300' },
  { from: /text-zinc-400/g, to: 'text-zinc-600 dark:text-zinc-400' },
  { from: /text-zinc-600/g, to: 'text-zinc-400 dark:text-zinc-600' },
  { from: /bg-zinc-800/g, to: 'bg-zinc-100 dark:bg-zinc-800' },
  { from: /bg-\[#0c0c0c\]/g, to: 'bg-zinc-50 dark:bg-[#0c0c0c]' },
  { from: /text-emerald-400/g, to: 'text-emerald-600 dark:text-emerald-400' },
  { from: /text-emerald-500/g, to: 'text-emerald-600 dark:text-emerald-500' },
  { from: /text-red-400/g, to: 'text-red-600 dark:text-red-400' },
  { from: /text-zinc-950/g, to: 'text-white dark:text-zinc-950' }, // Mostly used in buttons
];

function processDir(dir: string) {
  const files = fs.readdirSync(dir);
  for (const file of files) {
    const fullPath = path.join(dir, file);
    if (fs.statSync(fullPath).isDirectory()) {
      processDir(fullPath);
    } else if (fullPath.endsWith('.tsx')) {
      let content = fs.readFileSync(fullPath, 'utf-8');
      
      // Prevent double-replacing if script is run multiple times
      if (content.includes('dark:bg-zinc-950')) continue;

      for (const { from, to } of replacements) {
        content = content.replace(from, to);
      }
      fs.writeFileSync(fullPath, content);
      console.log(`Updated ${fullPath}`);
    }
  }
}

processDir('./src');
console.log('Done!');
