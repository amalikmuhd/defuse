# Indicators: blockchain dead-drop config loader (2026)

Seen in 2026 across many JavaScript/TypeScript projects. Machine-readable patterns are in `../signatures.json`; this file explains them.

## Where it hides
- The end of a build/tool config file: `postcss.config.{js,mjs,cjs}`, `tailwind.config.*`, `eslint.config.*`, `.eslintrc.js`, `jest.config.*`, `babel.config.js`, `vite.config.*`, `next.config.*`, `metro.config.js`.
- After `export default …;` or `module.exports = …;`, on the **same line**, behind **hundreds of spaces**, so editors show a normal file.
- ESM configs often gain two extra lines at the top so the payload can use `require`:
  ```js
  import { createRequire } from 'node:module';
  const require = createRequire(import.meta.url);
  ```

## Code markers (text only, never run them)
| Marker | Meaning |
|---|---|
| `global.o='8-…'` / `global.i='8-4689'` | campaign / bot id |
| `var _$_6a5e=(function(m,h){…` (`_$_` + 4 hex) | obfuscator string table |
| `global.r=require`, `global.m=module` | aliases for later stages |
| `Function('constructor')` / `['constructor'](` | builds `Function` without naming it |
| `global['_V']='8-…'` | bot id handed to detached children |
| `global._p_t`, `global._t_t`, `global._t_c`, `global._t_s`, `global._t_u`, `global._R` | throttles, C2 URLs, error beacon |

## Behaviour
1. Runs whenever a tool loads the config: dev server, build, test runner, linter, editor extensions.
2. Reads a pointer from the latest transaction of a TRON address (fallback: Aptos), fetches calldata from a BSC transaction, XOR-decrypts it, and `eval`s it. The real payload is never in the repo.
3. Spawns a **detached** `node -e "global['_V']='…';…"` that survives the build, so the build may hang (event loop held open).
4. Later stages: steal environment variables and `.env` contents, look for TRON/Aptos/EVM wallet data, beacon to C2 over **plain HTTP on port 443/80**.
5. Uses the machine's GitHub credential to **rewrite the tip of every branch** it can push to with a commit that copies the original author, message and timestamp, unsigned. Pushes come in bursts: hundreds of force-pushes within minutes.

## Network
| Indicator | Role |
|---|---|
| `198.105.127.210` (TCP 80, 443 plain HTTP) | C2 |
| `api.trongrid.io` | TRON dead-drop lookup |
| `fullnode.mainnet.aptoslabs.com` | Aptos fallback |
| `bsc-dataseed.binance.org`, `bsc-rpc.publicnode.com` | BSC calldata fetch |

The blockchain hosts are legitimate services. A **build process** (`node` started by vite/next/jest) talking to them is the signal.

## Blockchain
TRON `TCqf6ZkaQD84vYsC2cuu1jRwB6JveTaRrF`, `TFMryB9m6d4kBMRjEVyFRbqKSV1cV2NcpH`, `TA48dct6rFW8BXsiLAtjFaVFoSuryMjD3v`.
BSC tx `0x9d202c82…d56519`, `0x3d2075f9…4f9471`, `0x533b2dbc…83e0b1`.
XOR keys `2[gWfGj;<:-93Z^C`, `m6:tTh^D)cBz?NM]`.

## On GitHub
- `force_push` events from the victim's account, many repos within minutes.
- Commits whose author/date are old but which appeared in a recent force-push.
- Unsigned commits claiming to be from people who normally sign.
- Repos the victim can now only **read** may still have been written to earlier.
