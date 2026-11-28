const pcap = require('pcap-parser');
var parser = pcap.parse('server.ts');
parser.on('packet', () => {});
parser.on('error', (e) => console.log('ERROR EVENT'));
parser.on('end', () => console.log('END EVENT'));
