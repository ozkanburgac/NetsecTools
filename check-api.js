import axios from 'axios';
axios.get('https://api.hackertarget.com/nmap/?q=scanme.nmap.org')
  .then(res => console.log(res.data))
  .catch(err => console.error(err.message));
