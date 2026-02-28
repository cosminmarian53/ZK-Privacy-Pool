import { poseidon2 } from "poseidon-lite";

function toLEBytes(bigintStr) {
  let hex = bigintStr.toString(16).padStart(64, '0');
  let bytes = [];
  for (let i = 0; i < 64; i+=2) {
    bytes.push(parseInt(hex.substr(i, 2), 16));
  }
  return bytes.reverse().map(b => "0x" + b.toString(16).padStart(2, '0')).join(', ');
}

let zeroValue = BigInt(0);
console.log("0 => [" + toLEBytes(zeroValue) + "],");
for (let i = 1; i <= 5; i++) {
    zeroValue = poseidon2([zeroValue, zeroValue]);
    console.log(i + " => [" + toLEBytes(zeroValue) + "],");
}
