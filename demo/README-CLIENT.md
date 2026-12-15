# Latticeway Client: Client package

For staff PCs. The full guide is `README.md` in the source tree; this page is the short version.

## Contents

| File | What it is |
|---|---|
| `Latticeway Client_0.1.0_x64-setup.exe` / `.msi` | The desktop app staff use: everything is available from the GUI |
| `lwclient.exe` | Command line for scripts, servers and terminal calls |
| `client.ps1` | One-shot demo client (works with `server.ps1` from the server package) |

Needs Windows 10 or 11 with **TPM 2.0** turned on: your device key is created inside the TPM, so your access works only on this computer.

## First use (GUI)

1. Sign up on your organisation's enrolment website with your work email, enter the emailed code, and wait for approval. Download the client from the same page.
2. Install and open **Latticeway Client**. Choose a device name and a passphrase (the app checks the TPM).
3. Choose **Enrol with a key** and paste the key from your sign-up page (`ztenrol1:…`).
   Without the website: *Save enrollment request*, send the file to IT, then *Import capsule* and check the **gateway peer ID** IT tells you.
4. From now on, entering your passphrase connects, in the office or from home. Everything below is in the app.

| Page | What you do there |
|---|---|
| **Home** | Connection state, gateway, trust, round-trip time |
| **Files → To the organisation** | Drop files; each is signed, encrypted, checked by the gateway and acknowledged with a signed receipt |
| **Files → To a colleague's device** | Pick a colleague (online ones are shown), drop files. They are asked to accept; the file goes end to end encrypted between your two devices and their device signs the receipt |
| **Files: receiving** | When a colleague sends you a file a dialog asks **Accept / Save to… / Decline**. Files land in your receive folder (default `Downloads\Latticeway\<sender>`); programs are refused |
| **Messages** | Notices from your organisation (confirm the ones that ask), messages from colleagues, and *New message*: encrypted on your PC for the recipient's computer only; you see when it is delivered and read |
| **Calls** | *New room* or *Start a call* (the room code is copied for you), share the code; colleagues use *Join with a code*. In a room: group call, private 1:1 call, whisper, chat, private messages, files, network panel |
| **Activity** / **This device** | What happened; identity, hardware key (TPM) and enrollment details, gateway addresses |

## Command line

```powershell
lwclient init   --dir C:\zt\me --name teller-01          # device key in the TPM
lwclient enrol-key -c C:\zt\me\client.toml ztenrol1:...   # key from the enrolment website
lwclient import -c C:\zt\me\client.toml --capsule capsule.json   # or: capsule from IT
lwclient device -c C:\zt\me\client.toml                         # hardware key status
lwclient ping   -c C:\zt\me\client.toml
lwclient send   -c C:\zt\me\client.toml statement.pdf               # to the organisation
lwclient peers  -c C:\zt\me\client.toml                             # colleagues you can send to
lwclient send   -c C:\zt\me\client.toml --to teller-02 report.xlsx  # to a colleague (they accept)
lwclient receive -c C:\zt\me\client.toml --dir received             # accept files from colleagues
lwclient messages -c C:\zt\me\client.toml                          # notices and messages
lwclient message -c C:\zt\me\client.toml --to teller-02 "text"     # end-to-end encrypted
lwclient ack    -c C:\zt\me\client.toml <notice id>                # confirm a notice
lwclient call   -c C:\zt\me\client.toml --new                       # new room; or give a room code
lwclient support-bundle -c C:\zt\me\client.toml -o pc-support.zip  # for IT: no keys or files
```

The passphrase is asked for, or read from `ZT_KEY_PASSPHRASE`. The capsule lists the gateway's office and internet addresses and the client tries both, so no setting is needed when you move. Only if IT asks, override them with `ZT_SERVER_ADDR=10.20.0.15:7443`.

## Try it

With `server.ps1` running (server package):

```powershell
powershell -ExecutionPolicy Bypass -File client.ps1                    # device teller-01
powershell -ExecutionPolicy Bypass -File client.ps1 -Name teller-02    # a second device: sends teller-01 a file and a message
powershell -ExecutionPolicy Bypass -File client.ps1 -Name dana -EnrolKey ztenrol1:...   # with server.ps1 -Portal
# a PC without TPM: add -LabKeys (and run server.ps1 with -AllowLabKeys)
```
