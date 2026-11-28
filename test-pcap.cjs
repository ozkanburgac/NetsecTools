const pcap = require('pcap-parser');
try {
  var parser = pcap.parse('server.ts');
  parser.on('packet', () => {});
  parser.on('error', (e) => console.log('ERROR EVENT:', e.message));
} catch(e) {
  console.log('SYNC ERROR:', e.message);
}
