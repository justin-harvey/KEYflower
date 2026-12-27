Encrypted chat is a two-party conversation between two flowers that have
already pollinated ([Pairing transports](pairing-transports.md)). It runs on a
Signal-style **double ratchet** built from ML-KEM-1024 and AES-256-GCM: every
message gets a one-time key, and every reply folds in a fresh post-quantum key
exchange, so a leaked session heals itself after one clean round trip.

## From the command line

Each side keeps a session file (passphrase-protected, `-s SESSION`). The
messages themselves are single lines of text, so you can carry them over
anything that moves a line: `ssh`, `nc`, a shared folder, a chat window.

| Step | Command | What it does |
|---|---|---|
| Responder starts | `kf chat start --role responder --invite bob.invite.json --expect @alice` | Writes an invite: a fresh ML-KEM-1024 prekey signed by the responder's ML-DSA-87 identity (`--hybrid` adds an X25519 leg). `--expect` says who may open the conversation: the first message has to carry that identity's signature |
| Initiator joins | `kf chat start --role initiator --invite bob.invite.json --expect @bob` | Checks the invite's signature against the pinned identity, refuses revoked keys, opens the session |
| Send | `kf chat send --text "hello"` (or a file name, or `-` for stdin) | Encrypts one message, advances the ratchet, prints one wire line (`-o FILE` to save it) |
| Receive | `kf chat recv msg.kfmsg` (or `-`) | Decrypts one wire line and advances the ratchet |
| Live | `kf chat live` | One long-lived session in memory: type to send, paste a wire line to receive, `:q` to quit |

The responder must receive the initiator's first message before it can send.
`kf tunnel` and `kf mcp` use the same ratchet for agent traffic
([Agent tunnels](agent-tunnels.md)).

The design memo below explains why the ratchet is built this way, what it
protects after a key leaks, and what it does not.
