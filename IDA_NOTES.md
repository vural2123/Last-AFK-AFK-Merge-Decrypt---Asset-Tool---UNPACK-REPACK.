# IDA Pro Findings

## Analyzed binary

```text
config.arm64_v8a/lib/arm64-v8a/libcocos2dlua.so
SHA-256: a12f2a31750669e3a582a55edcd149446eb828f7e901f57fefb3c82f71446e42
Architecture: ARM64
```

IDA's `ida-pro-mcp` registration did not initialize in the client, but the MCP
server running inside the open IDA session was reachable directly at
`http://127.0.0.1:13338/mcp`. The active IDB metadata matched the binary above.

## Relevant functions and data

| Address | Symbol / purpose |
| --- | --- |
| `0x6FA44C` | `cocos2d::caesars::Packager::Packager` — CPF header and TOC parser |
| `0x6FB0CC` | `cocos2d::caesars::Packager::getFileData` — external/embedded payload loading, LZMA and substitution decode |
| `0x6FB5E8` | `cocos2d::caesars::PackageTextureReader::createTextureWithData` — custom texture header and image creation |
| `0x70AC28` | `LzmaDecode` — raw LZMA1 decoder setup |
| `0x10533D8` | External payload path format string: `%s/f_%s/%d.pf` |

## Confirmed CPF behavior

- Magic is `cpf`.
- Byte 3 is the package version; bytes 4–5 are the big-endian entry count.
- Each TOC record contains a substitution-encoded, null-terminated filename,
  three big-endian 32-bit fields, and a one-byte flag.
- Even versions load payloads from `f_<package>/<fieldA>.pf`.
- Odd versions use payloads embedded after the TOC.
- Flag 3 is raw data.
- Other relevant flags use raw LZMA1 with an 8 MiB dictionary, `lc=3`, `lp=0`,
  and `pb=2`. Flag 1 also uses the substitution transformation.
- Texture format IDs of 100 or greater are passed to the engine image decoder.
  In this build, format 103 payloads contain a standard PNG or JPEG after the
  custom header.
- A nonzero byte 4 selects the five-byte compact header: its low nibble is the
  texture format, bits 6–7 carry the level value, and bit 4 is preserved.
- Standard-header flag `0x10` adds a four-byte big-endian secondary-alpha size.
  The main ETC1 block is followed by a second ETC1 alpha block.

## Dataset observations

- 38 packages, all version 2
- 9,919 referenced entries
- Entry flags: 3,404 flag-1; 1,051 flag-2; 5,242 flag-3; 222 flag-4
- Texture headers: 5,242 format-103; 633 format-3; 25 format-1; 20 format-5;
  373 format-7 (ETC1)
- 678 compact-header textures and 372 ETC1 textures with secondary alpha
- 59 case-insensitive decoded-path collision groups across packages
- Three collision groups have different content, so flattening all packages
  into one Windows directory would lose data
- One unreferenced physical payload: `f_init_res_19\305.pf`
