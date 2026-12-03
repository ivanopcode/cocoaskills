# Released project env templates

Each file holds the exact LF bytes that `write_env_files` of the named csk
releases wrote to `.agents/env.sh` or `.agents/env.ps1`. They were produced by
loading `src/csk/env_files.py` from every `v0.*` tag and calling
`write_env_files` on an empty directory; identical outputs were merged into one
file named after the first and last release that wrote it. No release between
v0.6.0 and v0.8.0 was tagged. On Windows the same releases wrote the CRLF form
(text-mode `write_text`), which the tests derive by replacing each LF.

| File | SHA-256 (LF) |
| --- | --- |
| `env.sh.v0.1.0-v0.6.0` | `5473b46316d9a763ae7679dfb73bdeb3961ad985c2d3b3b5189cc059210c1c32` |
| `env.sh.v0.8.0-v0.18.3` | `04cfca9d460f302130a640919ac3c06ee82db4be253090c4b152e4ed8d5fcc00` |
| `env.sh.v0.19.0-v0.25.0` | `eb6fa96a335e502c7288097ccb5c7835ca206f1a661a00e964a76495f8c350ed` |
| `env.ps1.v0.1.0-v0.18.3` | `8d1669cd70829ccbf64ec0df2375c7adb1f3d8b081d1a1f5cfb8c4696ed751da` |
| `env.ps1.v0.19.0-v0.24.1` | `ff0b239d52ef7be6785bd48ce8446c76968afdd80d3a64d40f584e26a44e59d5` |
| `env.ps1.v0.25.0` | `c4b3c001c86cbecce7378767ab6c7ef486b0e0cebebdda61d0897fa72c586b20` |
