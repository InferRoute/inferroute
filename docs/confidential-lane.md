# The confidential lane — `ir --confidential`

> Your words are encrypted on your machine and can only be opened inside a hardware enclave
> that your machine verified itself, moments ago — not on anyone's word.

This document says exactly what that sentence means, how it is achieved, what the client
checks, and what it cannot check. The display in the terminal is rendered from the same
receipt this document describes; nothing on screen can be stronger than what is written here.

## What happens when you run it

```
ir                                      # picker → enclave-backed picks open confidentially (the default)
ir --model glm-5.2                      # confidential by default for enclave-backed models
ir --model glm-5.2 --plain              # opt out: the standard lane, and it says so
ir pi --model glm-5.1                   # Pi on the confidential lane (native OpenAI dialect, no translation)
ir opencode run "…"                     # OpenCode, same
ir goose                                # Goose, same
ir openhands --model glm-5.1            # OpenHands (LiteLLM; sealed-only, no plaintext fallback)
ir codewhale --model glm-5.2            # CodeWhale, same
ir cline                                # Cline: prints its settings values + installs the guard
ir confidential daemon start            # a sealed session that outlives the command
ir --confidential -c                    # continue the latest session, still sealed
ir confidential show                    # re-print the last session's panel
ir confidential card                    # export the last panel as an SVG card
ir confidential models                  # models that can run confidentially
```

Inside Claude Code the model reads `glm-5.1 [confidential]` and the status line at the bottom
stays pinned for the whole session: `🔒 confidential · glm-5.1 · enclave verified 01:04Z · 391 KB sealed here · 0 B in the clear`
(the figures come from the receipt, which the session rewrites after every turn). Without `--model`
the usual picker opens, narrowed to enclave-capable models; before Claude Code takes the screen the
panel waits for Enter (or 20 s).

The model itself is told the truth about where it runs: every request carries a short preamble
derived from the receipt (model, instance, which checks passed, the receipt path, the stated
limitations, and that the session is not on Anthropic's servers), so "is this private?" is answered
from facts rather than a guess about a vendor cloud. `ir --resume` recognises a confidential session and resumes it on the
confidential lane; what that does not cover is under "Reopening a conversation".

**Reopening a conversation.** `ir` doesn't open a conversation that was sealed on a lane InferRoute or Anthropic can
read, with or without `--plain`. If it can't tell, it reopens it sealed or refuses; with `--plain`, it asks first. This covers
what `ir` starts. It does not cover `/resume` inside a running Claude Code session, the session lists inside OpenCode
and Goose, a prompt piped in from another program, or `claude` started without `ir`: those can open any conversation stored on this computer.

1. **Attestation, fetched by you, from the operator, with your own challenge.** The client draws
   a random 32-byte nonce and asks the enclave operator for the evidence of every running instance
   of the model (an unauthenticated, public endpoint). This request never goes through InferRoute:
   the point is that you do not have to trust InferRoute about it. *Where* that endpoint is comes
   from the operator profile the carrier serves (`GET /confidential/endpoints`) — no operator
   address is compiled into the client. That transfers no trust: the profile is a locator, and
   every byte fetched through it is verified below against Intel's pinned root, Intel's and
   NVIDIA's own services, your nonce, and InferRoute's recorded builds. A tampered profile can
   only point at another genuinely attested enclave — which then fails the recorded-build check —
   or at nothing.
2. **Seven checks, on your device, no vendor SDK** (`inferroute_local/confidential/attest.py`):

   | check | what it proves |
   |---|---|
   | fresh challenge answered | your nonce is inside the signed body → made for this session, not replayed |
   | signature valid | the body is signed by the key in the instance's certificate |
   | key bound to enclave | the Intel TDX quote's `report_data[32:64]` = SHA-256 of that certificate's public key → the hardware quote commits to the signer |
   | genuine TDX, debug off | `tee_type` 0x81, quote v4, TD DEBUG attribute clear |
   | published build | MRTD + RTMR0–3 all appear in one config of the operator's published measurement registry |
   | recorded build | MRTD + RTMR1–3 (the VM image) is a build InferRoute has recorded and watches; an unrecorded build is refused (`IR_CONFIDENTIAL_ALLOW_NEW_BUILD=1` opens with a warning). RTMR0 — the host's boot-firmware configuration — legitimately varies across hosts and is not part of the identity |
   | certificate chain sound | every embedded PCK certificate verifies under the next, ending in a self-signed root |
   | **encryption key bound to enclave** | the quote's `report_data[0:32]` = SHA-256(your nonce ‖ the instance's ML-KEM public key) → the hardware quote commits to the very key your requests are sealed to |

   Then six online checks, against Intel's and NVIDIA's own services (`attest_intel.py`,
   `attest_nvidia.py`), run only for the instances a session could pin:

   | check | what it proves |
   |---|---|
   | quote signed by the hardware | the quote's ECDSA signature verifies under its attestation key; the Quoting Enclave report commits to that key and is signed by the PCK certificate |
   | Intel root of trust | the PCK chain ends in Intel's published SGX Root CA (public key pinned in the client) |
   | nothing revoked | no certificate in the chain is on Intel's PCK CRL or Root CRL (CRLs verified under their issuers, within validity) |
   | platform firmware current | the platform's CPU/PCE SVNs and the TD's TEE TCB SVN match a level in Intel's signed TCB Info (verified under Intel's TCB signing chain) whose status is UpToDate / SWHardeningNeeded |
   | Quoting Enclave current | MRSIGNER / ISVPRODID / attributes / miscselect match Intel's signed QE Identity, ISVSVN at an up-to-date level |
   | GPU reports inside the signed evidence | the GPU reports handed to NVIDIA are read from **inside** the enclave-signed attested body (the bytes the quote-bound key signed for this challenge), and the loose copy the API also returns must be identical |
   | GPUs verified by NVIDIA | every GPU's attestation report submitted to NVIDIA's Remote Attestation Service for **this session's challenge** (SHA-256(nonce ‖ enclave key) — the same value the TDX quote commits to); NVIDIA's ES384 verdict verified against its JWKS; per GPU: signature, cert chain, nonce match, driver + VBIOS measurements match NVIDIA's reference manifests, secure boot on, debug off |

   What leaves your machine for these: the platform's FMSPC (6-byte family id) to Intel; the GPU
   reports and certificates (hardware measurements) plus the challenge to NVIDIA. Nothing about you
   or the conversation. Unreachable services fail closed. The relay also serves the list of builds
   InferRoute has recorded since this client shipped (additions only).

   An instance is *verified* only if all fifteen pass. Fail-closed: a check that cannot be run is a
   failure, and an empty fleet is never "verified".
3. **Pin.** The session picks one instance that is both verified and able to accept sealed
   requests, and keeps it for the whole session (this also keeps the enclave's own prefix cache
   warm — measured: cache hits on turn two, invisible to anyone outside the enclave).
4. **Seal every request on your device** (`e2ee.py`): a fresh ML-KEM-768 encapsulation to the
   instance's key, HKDF-SHA256, ChaCha20-Poly1305. The response is encrypted by the enclave to
   a per-request key that also never leaves your process. The byte format is the one the
   operator's own clients speak; it is re-implemented here so every byte can be read in one file.
5. **Native dialects, translate only where the agent cannot.** The enclaves speak OpenAI Chat
   Completions. Pi, OpenCode and Goose speak it too, so their requests are sealed **as-is** through
   the local `/v1/chat/completions` — no translation anywhere. Claude Code speaks only the
   Anthropic Messages API, so for it the client translates on your device (`translate.py`):
   the enclave speaks OpenAI Chat Completions. On the normal lane InferRoute translates; on this
   lane InferRoute cannot see the request, so the client does — including tools, tool results,
   images, streaming, and reasoning (`thinking` blocks). Claude Code's `metadata.user_id` is
   dropped before sealing: the model does not need it.
6. **Relay.** The sealed blob travels `you → InferRoute → enclave operator → enclave`. InferRoute's relay
   (`/confidential/invoke`) adds its provider credential and forwards bytes; it logs who, which
   model and instance, sizes, timing and status — never a body. With your own operator key and profile
   (`IR_OPERATOR_API_KEY` + `IR_OPERATOR_PROFILE`) InferRoute is not in the path at all.
7. **Receipt.** `~/.inferroute/confidential/receipts/<time>-<session>.json` records every check
   with its reason, the instance's measurements, the counters (bytes sealed here, bytes opened
   here, tokens), every pin/switch/re-verification event, and the stated limitations.

If any step fails, the session **refuses to open** and says why. It never falls back to the
normal lane silently. If the machine serving a session disappears mid-session, the client switches only to another machine it has verified, and records the switch. On the Probant lane that may also mean another MODEL: the receipt's `served_by` names every machine that served, with the evidence each was verified against, and the count is shown on the trust card.

## What this does not prove

Rendered on screen as stated limitations, never as passed checks:

* ~~The encryption key is attributed, not attested~~ — **closed 2026-09-12.** It looked
  unbound because the obvious derivations (hash of the key, of the nonce, of both as bytes) did
  not match. The operator's evidence service in fact derives the quote's challenge as
  `sha256((nonce + e2e_pubkey).encode())` — the nonce *string* concatenated with the base64 key
  *string* (visible in its open-source runtime). Confirmed live on 8/8 instances across both model
  families, with a negative result for every other instance's key. The client now fetches the
  instance keys first, verifies the quote against exactly those keys, and refuses to seal to any
  key the quote did not commit to. No change on the provider's side was needed.
* **Build review.** The one place the proof leans on the operator is the image: an operator who
  published *and ran* a backdoored enclave image would pass Intel's and NVIDIA's checks (they truthfully
  attest whatever runs). InferRoute therefore keeps its own record of the builds it has seen — one VM
  image today, identical across every enclave-backed model — and refuses unrecorded ones.

  Three of that build's four measurements are no longer taken on trust. On 2026-09-12 InferRoute
  recomputed them on its own machine from artifacts the operator publishes — the guest firmware
  blob from the open build repository, and the bootloader chain, kernel command line and initial
  RAM filesystem read out of the published guest disk image — and all three matched the enclaves
  serving live traffic exactly:

  | measurement | covers | status |
  | --- | --- | --- |
  | MRTD | the guest firmware, i.e. the trust domain's initial state | reproduced by InferRoute |
  | RTMR1 | partition table, shim and GRUB, Authenticode-hashed as the firmware loads them | reproduced by InferRoute |
  | RTMR2 | owner-key variables, the kernel command line and the initramfs | reproduced by InferRoute |
  | RTMR3 | a list of root-filesystem files | recorded and watched |

  `scripts/reproduce_enclave_build.py` is that computation, and it takes the image locator as an
  argument rather than embedding one, so anyone can re-run it against any published image. It needs
  no cooperation from the operator and no credentials: the disk image is a public download, and only
  about a gigabyte of it is read, over HTTPS range requests.

  **What the measurements do not cover, stated plainly.** We audited the operator's published image
  on 2026-09-12 and found three things a reader should know. The measured set is the firmware, the
  boot chain, and roughly two dozen configuration paths — it does not include `/usr`, the systemd
  units, the container images, or the libraries the model loads. The operator holds the disk
  encryption key themselves; it is not sealed to the measurement. And the root filesystem is
  decrypted and mounted before the application-level measurement is taken, through a stock overlay
  mechanism whose own configuration file is not in the measured set. Taken together: an operator
  who wanted to change the code the model runs could do so without changing any measurement this
  device checks.

  So the honest boundary is this. The hardware proves your words reach a genuine, non-debuggable
  Intel TDX enclave, that the key you sealed to is held inside it, and that nothing in transit can
  read them. That the enclave's own software does not retain your words is a claim about the
  operator's published image. It is a checkable claim — the image is public and we recompute what
  we can — but it is not one the attestation itself establishes.
  (GPU↔VM pairing, formerly listed here, is a related case: see the GPU limitation.)
* **Metadata is visible to relays**: message sizes, timing, model, instance id. The words are not.
* **Server-side repair heuristics are off.** The normal lane applies model-specific fix-ups
  (fenced-JSON early stops, tool-call text repairs). This lane cannot, because it cannot see the
  text. Expect slightly more rough edges on long agentic runs.

## Verified live (2026-09-12)

**Product path, deployed:** real Claude Code → `ir --confidential` → `api.inferroute.ai`
(relay image `20260912-005639-0546461`) → GLM-5.2 and Kimi-K2.6 enclaves; Bash and Read tools
ran; the relay's metadata log holds user, instance, sizes, timing — and no words.


Both TEE model families, through the encrypted path, zero errors: `moonshotai/Kimi-K2.6-TEE`
(vLLM) and `zai-org/GLM-5.2-TEE` (SGLang) — non-streaming, streaming with reasoning, and a full
tool-call round trip. Then real Claude Code, headless, through `ir --confidential`: it ran `ls`
with its Bash tool and reported the count — 3 requests, 391.8 KB sealed on-device, 0 plaintext
bytes left the machine.

## Files

```
inferroute_local/confidential/
  attest.py     evidence parsing + the six checks + LABELS/LIMITATIONS the display prints
  e2ee.py       ML-KEM-768 / HKDF / ChaCha20-Poly1305 envelope, streaming opener
  translate.py  Anthropic ⇄ OpenAI, request and streaming response
  transport.py  InferRouteRelay and DirectOperator carriers; the operator profile (run-time locator)
  session.py    verify → pin → seal → open → receipt; nonce pool; re-verification; refusal
  server.py     the per-session 127.0.0.1 endpoint Claude Code talks to
  receipt.py    the receipt on disk
  display.py    the panel, the fleet table, the closing line, the SVG card
inferroute_cli/confidential.py   `ir --confidential`, `ir confidential …`
tests/test_confidential_*.py     known-positive / known-negative pairs for every layer
```

Extra dependencies: `pip install 'inferroute[confidential]'` (`cryptography>=50` bundles
ML-KEM; `kyber-py` is a pure-Python fallback the code picks up automatically).
