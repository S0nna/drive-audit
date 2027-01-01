# drive-audit

Find out what is filling up your Windows drive, without risking your files.

`drive_audit.py` scans a drive, finds folders that are very large or stuffed with thousands of small files, and asks an AI model running on your own PC which ones look safe to clean up. **It never deletes, moves or changes anything.** It only writes two reports, and you decide what to do.

## What you need

- Windows and Python 3.10 or newer (no extra packages)
- A local AI server such as [llama.cpp](https://github.com/ggml-org/llama.cpp) (optional, see `--no-llm` below)

## Quick start

1. Install llama.cpp, then open a new terminal:

   ```
   winget install --id ggml.llamacpp -e
   ```

2. Start the AI server and leave it running. The first start downloads a model of about 5.7 GB. These settings suit a graphics card with 8 GB of memory:

   ```
   llama-server -hf unsloth/Qwen3.5-9B-GGUF:Q4_K_M --no-mmproj -ngl 99 -c 8192 -np 1 --reasoning off --port 8080
   ```

3. In a second terminal, in the folder with the script, run the audit:

   ```
   python drive_audit.py
   ```

## What you get

- `cleanup_report.md`: the folders it found, grouped by type, with the most recoverable space first
- `unsure_folders.md`: a short list of folders the model couldn't identify, ready to paste into Claude or another assistant

Each folder gets one label:

| Label | Meaning |
|---|---|
| SAFE_CACHE | Temporary files and caches |
| PROJECT_BLOAT | `node_modules`, Python environments, build output |
| APP_OR_GAME | Programs and games, keep |
| PERSONAL_DATA | Your documents and media, keep |
| UNSURE | Find out what it is before touching it |

The labels come from a small AI model and can be wrong, so check a folder before you delete it.

## Useful options

| Option | What it does |
|---|---|
| `-d D:\` | Scan another drive or folder (repeat for several) |
| `--no-llm` | Scan without AI; every folder is listed as UNSURE |
| `--min-mb 500` | Only list bigger folders (default 250 MB, or over 5,000 files) |
| `--out FOLDER` | Save the reports in another existing folder |
| `--url ADDRESS` | Use a different OpenAI-compatible server |

Run `python drive_audit.py --help` for the rest.

## Privacy

With the default settings, folder and file names only go to the AI server on your own PC. The reports contain those names too, so look through them before sharing.

Windows system folders, `Program Files` and the Recycle Bin are skipped.

## License

[MIT](LICENSE)
