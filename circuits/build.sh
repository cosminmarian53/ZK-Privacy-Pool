#!/bin/bash
set -e

echo "1. Compiling the circuit..."
circom withdraw.circom --r1cs --wasm --sym

echo "2. Generating Powers of Tau file locally..."
if [ ! -f "pot14.ptau" ]; then
    npx snarkjs powersoftau new bn128 14 pot14_0000.ptau -v
    npx snarkjs powersoftau contribute pot14_0000.ptau pot14_0001.ptau --name="First contribution" -v -e="some random text"
    npx snarkjs powersoftau prepare phase2 pot14_0001.ptau pot14.ptau -v
fi

echo "3. Running Groth16 Trusted Setup..."
npx snarkjs groth16 setup withdraw.r1cs pot14.ptau withdraw_0000.zkey

echo "4. Contributing to the Phase 2 ceremony (Dummy contribution)..."
npx snarkjs zkey contribute withdraw_0000.zkey withdraw.zkey --name="PunkZ Contributor" -v -e="punkz random entropy 12345"

echo "5. Exporting Verification Key..."
npx snarkjs zkey export verificationkey withdraw.zkey verification_key.json

echo "✅ Circuit build and trusted setup complete!"
