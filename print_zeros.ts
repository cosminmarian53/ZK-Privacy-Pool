import { poseidon2 } from "poseidon-lite";
let zeroValue = BigInt(0);
console.log("0 => " + zeroValue.toString(16).padStart(64, '0'));
for (let i = 1; i <= 5; i++) {
    zeroValue = poseidon2([zeroValue, zeroValue]);
    console.log(i + " => " + zeroValue.toString(16).padStart(64, '0'));
}
