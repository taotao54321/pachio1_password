# NES Mezase Pachi Pro: Pachio-kun (J) password library

## CLI usage

```sh
# load game state from password
cargo run --example=load -- 'ぷぱがぶよがぜつぱげびかぺきがこ' > state.json

# save game state to password
cargo run --example=save -- state.json

# enumerate cheat passwords
cargo run --example=cheat --

# enumerate shortest passwords
cargo run --example=shortest --
```
