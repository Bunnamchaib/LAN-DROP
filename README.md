# LAN-DROP

LAN-DROP is a Windows-based local file drop host for fast file transfers over the same LAN. It lets a phone, tablet, or another computer upload files directly to a selected folder on the host PC by opening a simple browser page or scanning a QR code.

This project is built for quick local transfer workflows: no cloud upload, no account system, and no extra mobile app required.

## Why LAN-DROP

- Send files from phone to PC over the same local network
- Use a browser-based upload page instead of installing a client
- Start from a desktop UI and share access with a QR code or direct URL
- Keep received files on your own machine in a folder you control

## Highlights

- Windows desktop host application
- Mobile-friendly web upload interface
- QR code access for fast connection
- Direct HTTP URL sharing inside the LAN
- Multi-file upload support
- Live upload progress tracking
- Pause, resume, and cancel upload controls
- Automatic duplicate filename protection
- Local upload statistics and activity log
- Optional headless mode for CLI-based hosting

## Tech Stack

- **Python** for the main application logic
- **Tkinter** for the Windows desktop host UI
- **Flask** and **Werkzeug** for the embedded local web server
- **HTML / CSS / JavaScript** for the browser upload interface
- **Pillow** for image handling
- **qrcode[pil]** for QR code generation
- **Windows networking commands** (`netsh`, PowerShell elevation flow) for firewall rule assistance

## How It Works

1. Start the host on a Windows machine.
2. Choose the destination folder for received files.
3. Start the LAN host.
4. The app generates a local HTTP URL and a QR code.
5. Open the link from another device on the same network.
6. Select files in the browser and upload them directly to the host PC.

## What Makes It Useful

- **Fast local workflow**: good for moving files from mobile devices to a PC without cables or cloud storage.
- **No dedicated client app required**: any device with a modern browser can upload.
- **Simple host control**: the desktop UI shows URL, QR code, activity, transfer progress, and destination folder.
- **Better transfer visibility**: upload state is tracked with progress, summary, and control actions.

## Technical Features

- Embedded local web server with these key routes:
  - `/` and `/index.html` for the upload page
  - `/health` for basic host status
  - `/api/info` for live host and upload state
  - `/api/upload-state` for progress snapshots
  - `/api/upload-control` for pause, resume, and cancel actions
  - `/upload` for file upload handling
- Automatic unique filename generation to avoid overwriting existing files
- Saved local host settings for folder, port, and window size
- Headless runtime support through CLI arguments
- Runtime handling for both source execution and packaged executable execution

## Run From Source

Install dependencies:

```bash
pip install flask pillow "qrcode[pil]"
```

Run the desktop host:

```bash
python server.py
```

Run in headless mode:

```bash
python server.py --headless --port 1111 --folder received_files --open-browser
```

## Included Files In This Repository Snapshot

- `server.py` - desktop host, embedded server, upload state management, QR generation, and CLI entry point
- `index.html` - browser-based upload UI
- `LAN-DROP.exe` - Windows executable build

## Best Use Cases

- Sending photos or videos from a phone to a Windows PC
- Quick local transfer inside a home or office network
- Temporary file drop station for shared LAN environments
- Simple internal transfer utility without cloud dependency

## Limitations

- Designed primarily for **local network use**
- The host device must stay running while accepting uploads
- Uses **HTTP inside the LAN** for simplicity; it is not intended as an internet-facing public upload service
- Windows is the primary host environment

## Version

Current application version in source: `v1.1.0`
