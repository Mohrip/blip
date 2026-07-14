<div align="center">

# blip

<h2>A tiny terminal radar for your services.</h2>

<img src="blip.svg" alt="blip dashboard" width="850">

</div>

## Installation

### Binary

Download the latest release for your platform and run it.

**macOS**

```bash
cd ~/Downloads
tar xzf blip_darwin_arm64.tar.gz
xattr -d com.apple.quarantine blip
./blip google.com:443 github.com:443
```

**Linux**

```bash
cd ~/Downloads
tar xzf blip_linux_amd64.tar.gz
chmod +x blip
./blip google.com:443 1.1.1.1:53
```

**Windows**

```powershell
.\blip.exe google.com:443 github.com:443
```

### Go

```bash
go install github.com/mohrip/blip@latest
```

Or build from source:

```bash
git clone https://github.com/mohrip/blip.git
cd blip
go build -o blip .
```

---

## Usage

Monitor services:

```bash
blip google.com:443 localhost:5432
```

Use labels:

```bash
blip api=https://example.com/health db=10.0.0.5:5432
```

Run once:

```bash
blip --once api=https://example.com/health
```

JSON output:

```bash
blip --json --once api=https://example.com
```

Read targets from a file:

```bash
blip
```

Supported target formats:

```
host:port
https://example.com
label=host:port
label=https://example.com
```

---

## Target File

Create a `Blipfile` or `blip.txt`:

```text
api=https://api.example.com/health
db=10.0.0.5:5432
redis=10.0.0.5:6379
```

Then run:

```bash
blip
```

---

## Options

```
-i, --interval    Check interval in seconds
-t, --timeout     Request timeout in seconds
-1, --once        Run one check and exit
--json            Output JSON
--insecure        Skip TLS verification
--no-color        Disable colors
-V, --version     Show version
```

---

## CI

```bash
blip --once api=https://api.example.com web=https://example.com
```

Returns `0` when all targets are healthy, otherwise `1`.

---

## License

MIT © Mohammed Alsaif