# Last AFK / AFK Merge CPF Asset Tool

Lossless unpack/repack tool for the CPF packages used by **Last AFK**
(`com.heliumgames.heroesbang`, version 1.6.1). The implementation was verified
against the ARM64 game library with IDA Pro.

The tool decodes `.pkg`/`.pf` assets, lets you edit the extracted files, and
rebuilds game-compatible packages. Unchanged stored payloads are reused byte
for byte. Every rebuilt entry is decoded and checked before the staged output
is committed.

## Requirements

- Python 3.9 or newer
- Pillow
- `texture2ddecoder` is required to expose this build's ETC1 textures as PNG
- `etcpak` is only required when an edited ETC1/BC1 texture must remain in its
  original compressed GPU format

Install all supported image dependencies:

```console
python -m pip install pillow texture2ddecoder etcpak
```

## Quick start

Open a terminal in the directory containing `decrypt.py`:

```console
cd path/to/cpf-asset-tool
```

Unpack all packages:

```console
python decrypt.py unpack "<path-to-game-assets>/res" "decoded"
```

Edit files below:

```text
decoded\packages\<package-name>\<original-asset-path>
```

Repack everything:

```console
python decrypt.py repack "decoded" "rebuilt"
```

The rebuilt package tree is written to:

```text
rebuilt\assets\res
```

For example, an edited file belonging to `init_res_29` appears below
`decoded\packages\init_res_29\...`. A successful one-file edit should report
that package with `1 rebuilt`; all other entries should be `reused`.

## Process selected packages

Unpack one package (the `.pkg` suffix is used here):

```console
python decrypt.py unpack "<path-to-game-assets>/res" "decoded_one" --pkg init_res_29.pkg
```

Repack one package (use the manifest package name without `.pkg`):

```console
python decrypt.py repack "decoded" "rebuilt_one" --pkg init_res_29
```

Set worker count when needed:

```console
python decrypt.py unpack "<path-to-game-assets>/res" "decoded" --workers 12
python decrypt.py repack "decoded" "rebuilt" --workers 12
```

## Important files and behavior

- `decoded\manifest.json` stores package structure, entry metadata, hashes,
  texture metadata, and package-specific decoded paths.
- `decoded\.cpf-cache` stores the original encoded payloads. Do not edit or
  delete it. It is what makes unchanged entries byte-identical.
- Files are namespaced by package because the game contains paths that collide
  on case-insensitive Windows filesystems. This prevents silent overwrites.
- The unreferenced source file `f_init_res_19\305.pf` is also cached and
  restored byte for byte.
- Repack output is first built and verified in a staging directory. A failed
  operation is not committed as a completed package set.

## Texture handling

The inspected build contains custom texture format IDs 1, 3, 5, 7, and 103,
using both standard and compact headers. Format 103 carries an ordinary PNG or
JPEG behind the game header. Compact RGB/RGBA textures and ETC1 textures,
including ETC1 files with a separate alpha block, are exposed as regular PNG
images. An edited format-103 image is embedded again as lossless PNG data, so
its decoded pixels are preserved exactly.

ETC1 and DXT1/BC1 are lossy GPU formats. If a package from another build uses
one of them, edited textures are rejected by default. The explicit choices are:

```console
# Keep the original GPU format; recompression is lossy
python decrypt.py repack "decoded" "rebuilt" --texture-policy preserve

# Convert edited ETC1/BC1 textures to lossless RGBA8888; files become larger
python decrypt.py repack "decoded" "rebuilt" --texture-policy rgba8888
```

Unchanged textures never need recompression and retain their original bytes.

## Verification performed on this build

- 38 CPF version-2 packages parsed
- 9,919 referenced entries unpacked and repacked successfully
- All 6,293 `.png`/`.jpg` assets opened successfully in Pillow after unpack
- 678 compact-header textures and 372 ETC1 textures with separate alpha decoded
- 1 unreferenced `.pf` preserved
- 9,958 package-related physical files compared with SHA-256
- 0 missing, extra, or different package files in a no-edit round trip
- A format-103 PNG edit rebuilt only one entry and survived a second unpack
  with identical dimensions and RGBA pixel bytes

Technical reverse-engineering details are recorded in [IDA_NOTES.md](IDA_NOTES.md).
