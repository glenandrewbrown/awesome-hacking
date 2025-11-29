# Reverse Engineering DAW Project Files

A comprehensive guide to extracting useful information (track names, plugin states, tempo data, etc.) from proprietary Digital Audio Workstation project files using hex analysis and existing tools.

---

## Table of Contents

- [Overview](#overview)
- [Tools Required](#tools-required)
- [DAW Format Characteristics](#daw-format-characteristics)
  - [FL Studio (.flp)](#fl-studio-flp)
  - [Ableton Live (.als)](#ableton-live-als)
  - [Logic Pro X (.logicx)](#logic-pro-x-logicx)
- [General Workflow](#general-workflow)
- [Existing Parsers & Libraries](#existing-parsers--libraries)
- [Practical Examples](#practical-examples)
- [Resources](#resources)

---

## Overview

DAW project files store complex musical arrangements including:
- **Track names and organization**
- **Plugin instances and their states/presets**
- **MIDI data and audio clip references**
- **Tempo maps and time signatures**
- **Automation data**
- **Mixer settings (levels, panning, routing)**

Most DAW vendors do not publish their file format specifications, making reverse engineering necessary to extract this data programmatically.

---

## Tools Required

### Hex Editors
| Tool | Platform | Description |
|------|----------|-------------|
| [HxD](http://mh-nexus.de/en/hxd/) | Windows | Lightweight, handles large files, raw disk editing |
| [WinHex](http://www.winhex.com/winhex/) | Windows | Advanced forensic features |
| [wxHexEditor](https://github.com/EUA/wxHexEditor) | Cross-platform | Open source, large file support |
| [Hexinator/Synalize It](https://hexinator.com/) | Cross-platform | Grammar-based parsing, visualization |

### Binary Analysis Tools
| Tool | Purpose |
|------|---------|
| [Binwalk](https://github.com/ReFirmLabs/binwalk) | Signature detection, archive extraction, entropy visualization |
| [Kaitai Struct](https://kaitai.io/) | Declarative binary format parsing DSL with Web IDE |
| [Veles](https://github.com/codilime/veles) | Statistical visualization of binary blobs |
| [010 Editor](https://www.sweetscape.com/010editor/) | Binary templates, scripting |

### Decompression Tools
```bash
# For Ableton .als files (gzipped XML)
gunzip -c project.als > project.xml

# Or using Python
import gzip
with gzip.open('project.als', 'rb') as f:
    xml_content = f.read()
```

---

## DAW Format Characteristics

### FL Studio (.flp)

**Format Type:** Binary, Event-based TLV encoding

**Magic Bytes:** `46 4C 68 64` ("FLhd")

**Structure:**
```
┌─────────────────────────────────────┐
│ Header Chunk ("FLhd")               │
│  - magic[4]: "FLhd"                 │
│  - size: uint32 (always 6)          │
│  - format: int16                    │
│  - num_channels: uint16             │
│  - ppq: uint16 (pulses per quarter) │
├─────────────────────────────────────┤
│ Data Chunk ("FLdt")                 │
│  - magic[4]: "FLdt"                 │
│  - size: uint32                     │
│  - events[]: Event stream           │
└─────────────────────────────────────┘
```

**Event System:**
| Event ID Range | Data Size | Total Bytes | Use Case |
|----------------|-----------|-------------|----------|
| 0-63 | 1 byte | 2 | Bytes, booleans |
| 64-127 | 2 bytes | 3 | Words, small ints |
| 128-191 | 4 bytes | 5 | DWords, floats |
| 192-255 | Variable | 2+ | Strings, structs, complex data |

**Key Event IDs for Useful Data:**
- Event ID `0x1C` at offset ~0x29: Registration status (00=demo, 01=registered)
- Text events (192-255 range): Track names, plugin names, sample paths
- Version string: Located at byte 24 as null-terminated ASCII

**Hex Identification Example:**
```
Offset    00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F
00000000  46 4C 68 64 06 00 00 00 00 00 04 00 60 00 46 4C  FLhd........`.FL
00000010  64 74 [size bytes] [event stream begins...]      dt..............
```

---

### Ableton Live (.als)

**Format Type:** Gzipped XML

**Magic Bytes:** `1F 8B` (standard gzip header)

**Extraction:**
```bash
# Rename and decompress
cp project.als project.als.gz
gunzip project.als.gz
# Result: readable XML in project.als (without .gz)

# Or preserve original
gunzip -k -S .als project.als
```

**XML Structure Highlights:**
```xml
<Ableton MajorVersion="5" MinorVersion="11.0" ...>
  <LiveSet>
    <Tracks>
      <AudioTrack Id="...">
        <Name><EffectiveName Value="Track Name Here"/></Name>
        <DeviceChain>
          <Devices>
            <!-- Plugin instances here -->
            <PluginDevice Id="...">
              <PluginDesc>...</PluginDesc>
            </PluginDevice>
          </Devices>
        </DeviceChain>
      </AudioTrack>
    </Tracks>
    <MasterTrack>...</MasterTrack>
    <Tempo><Manual Value="120"/></Tempo>
  </LiveSet>
</Ableton>
```

**Key Challenges:**
- Complex ID/pointee reference system throughout
- Format varies between major (and some minor) releases
- Automation encoding differs from MIDI spec conventions

**Note:** Ableton reads uncompressed XML with .als extension - no need to re-gzip for testing modifications!

---

### Logic Pro X (.logicx)

**Format Type:** macOS Bundle/Package containing binary + plists

**Structure:**
```
ProjectName.logicx/
├── Alternatives/
│   └── 000/
│       ├── ProjectData          # Main binary (proprietary)
│       └── ...
├── Resources/
│   └── ...
├── Media/
│   └── Audio Files/
└── ...
```

**Accessing Package Contents:**
- Right-click .logicx file in Finder
- Select "Show Package Contents"

**Key Files:**
- `ProjectData`: Core binary file (undocumented, proprietary)
- Various `.plist` files: Readable XML/binary property lists
- `Media/`: Audio file references

**Reverse Engineering Approach for Logic:**
1. Create baseline project with known settings
2. Make one change at a time, save, compare bytes
3. Use comparative hex analysis to identify parameter locations
4. Logic stores many values as 16-bit little-endian floats

**Plugin Preset Files (.pst):**
- 28-byte header (file identifier)
- Sequential 8-byte groups for each parameter
- Values encoded as 16-bit little-endian floats

---

## General Workflow

### Phase 1: Initial Analysis

```bash
# 1. Identify file type
file project.flp
file project.als

# 2. Check for compression
binwalk project.als  # Will show gzip signature

# 3. Entropy analysis (detect encryption/compression)
binwalk -E project.flp

# 4. Extract strings
strings -n 8 project.flp | head -50
```

### Phase 2: Structure Discovery

1. **Create Test Projects:**
   - Make minimal project with known values
   - Set specific track name: "TESTTRACK001"
   - Add plugin with memorable preset name

2. **Hex Search:**
   ```bash
   # Search for known strings in hex
   xxd project.flp | grep -i "TESTTRACK"
   ```

3. **Comparative Analysis:**
   - Save project → modify one element → save again
   - Compare hex dumps to isolate changes:
   ```bash
   xxd project_v1.flp > v1.hex
   xxd project_v2.flp > v2.hex
   diff v1.hex v2.hex
   ```

### Phase 3: Pattern Recognition

1. **Identify Chunk/Event Boundaries:**
   - Look for repeating magic bytes
   - Find length prefixes before data blocks

2. **Map Data Types:**
   - Integers: Little-endian vs big-endian
   - Floats: IEEE 754 (32-bit or 16-bit)
   - Strings: Null-terminated, length-prefixed, or fixed-width

3. **Document Findings:**
   - Create Kaitai Struct (.ksy) definition for reusable parsing

### Phase 4: Build Parser

```python
# Example: Basic FLP header parser
import struct

def parse_flp_header(filepath):
    with open(filepath, 'rb') as f:
        magic = f.read(4)
        if magic != b'FLhd':
            raise ValueError("Not a valid FLP file")

        size = struct.unpack('<I', f.read(4))[0]
        format_ver = struct.unpack('<h', f.read(2))[0]
        num_channels = struct.unpack('<H', f.read(2))[0]
        ppq = struct.unpack('<H', f.read(2))[0]

        return {
            'format': format_ver,
            'channels': num_channels,
            'ppq': ppq
        }
```

---

## Existing Parsers & Libraries

### Multi-DAW Tools

| Tool | Formats | Language | Features |
|------|---------|----------|----------|
| [dawtool](https://github.com/offlinemark/dawtool) | ALS, FLP, CUE | Python | Time markers, tempo automation |
| [Jukeblocks](https://jukeblocks.io/convert/) | ALS ↔ FLP | Web | Full project conversion |

### FL Studio Specific

| Tool | Language | Notes |
|------|----------|-------|
| [PyFLP](https://pyflp.readthedocs.io/) | Python | Comprehensive parser, active development |
| [FLParser](https://github.com/monadgroup/FLParser) | .NET/C# | Full project loading |
| [node-flp](https://github.com/nicksellen/node-flp) | Node.js | Basic parsing |
| LMMS flp_import | C++ | Part of LMMS DAW source |

### Ableton Live Specific

| Tool | Language | Notes |
|------|----------|-------|
| [guard-live-set](https://github.com/mgarriss/guard-live-set) | Ruby | Auto XML conversion for git |
| [ALS-ExportKit](https://github.com/Ableton/ALSExportKit) | C++ | Official (limited), requires license |

---

## Practical Examples

### Extract Track Names from FLP (using PyFLP)

```python
import pyflp

project = pyflp.parse("song.flp")

# Get channel names
for channel in project.channels:
    print(f"Channel: {channel.name}")

# Get arrangement track names
for track in project.arrangements[0].tracks:
    print(f"Track: {track.name}")

# Get plugin information
for channel in project.channels:
    if hasattr(channel, 'plugin'):
        print(f"Plugin: {channel.plugin.name}")
```

### Extract Data from Ableton ALS

```python
import gzip
import xml.etree.ElementTree as ET

# Decompress and parse
with gzip.open('project.als', 'rb') as f:
    root = ET.fromstring(f.read())

# Extract track names
for track in root.findall('.//AudioTrack'):
    name = track.find('.//Name/EffectiveName')
    if name is not None:
        print(f"Track: {name.get('Value')}")

# Extract tempo
tempo = root.find('.//Tempo/Manual')
if tempo is not None:
    print(f"Tempo: {tempo.get('Value')} BPM")

# Extract plugin names
for device in root.findall('.//PluginDevice'):
    desc = device.find('.//PluginDesc')
    if desc is not None:
        # Plugin info nested in desc
        print(f"Plugin found: {ET.tostring(desc)[:100]}...")
```

### Kaitai Struct Definition (FLP Header)

```yaml
# flp.ksy - Kaitai Struct definition
meta:
  id: flp
  file-extension: flp
  endian: le

seq:
  - id: header
    type: header_chunk
  - id: data
    type: data_chunk

types:
  header_chunk:
    seq:
      - id: magic
        contents: "FLhd"
      - id: size
        type: u4
      - id: format
        type: s2
      - id: num_channels
        type: u2
      - id: ppq
        type: u2

  data_chunk:
    seq:
      - id: magic
        contents: "FLdt"
      - id: size
        type: u4
      - id: events
        size: size
```

---

## Resources

### Documentation & Specifications

- [PyFLP Format Documentation](https://pyflp.readthedocs.io/en/latest/architecture/flp-format.html) - Detailed FLP event system
- [Ableton File Format - Archive Team](http://fileformats.archiveteam.org/wiki/Ableton_Live)
- [Logic Pro Format - Library of Congress](https://www.loc.gov/preservation/digital/formats/fdd/fdd000640.shtml)
- [Kaitai Struct Format Gallery](https://formats.kaitai.io/)

### Talks & Presentations

- [dawtool @ Audio Developer Conference 2020](https://github.com/offlinemark/dawtool) - Reverse engineering ALS/FLP files

### Communities

- [Ableton Forum - Decoding ALS](https://forum.ableton.com/viewtopic.php?t=121089)
- [Image-Line Forums - FLP Format](https://forum.image-line.com/viewtopic.php?t=74007)
- [Logic Pro Help Forums](https://www.logicprohelp.com/forums/)

### Related Tools from this Repository

- **Hex Editors:** HxD, WinHex, wxHexEditor
- **Binary Analysis:** Binwalk, Kaitai Struct, Veles
- **Forensics:** Autopsy, sleuthkit

---

## Legal Considerations

Reverse engineering for interoperability, research, and personal use is generally permitted in many jurisdictions. However:

- Respect software EULAs when applicable
- Don't distribute tools that circumvent copy protection
- Use findings for legitimate purposes (data recovery, format preservation, interoperability)

---

*This guide is part of the [Awesome Hacking](https://github.com/sindresorhus/awesome) collection.*
