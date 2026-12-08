# Encrypted repository

Everything here except this file and `run.sh` is encrypted with
[age](https://age-encryption.org) to a post-quantum hybrid key
(ML-KEM-768 + X25519). The private key is in `key.age`, wrapped with a
passphrase.

```sh
brew install age     # needs age >= 1.3
./run.sh             # asks for the passphrase the first time, then starts
```

`./run.sh help` lists the commands; the full documentation unlocks into
`docs/README.md`. Without the passphrase, there is nothing to read here.
