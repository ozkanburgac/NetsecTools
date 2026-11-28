import { execSync } from 'child_process';
try {
  console.log(execSync('nmap --version').toString());
} catch (e) {
  console.log('nmap not found');
}
