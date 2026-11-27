# xxextractor

A C11 library that finds and extracts embedded files from binaries such as
firmware, installers, and disk images. It can report file types, offsets, and sizes.

Build with CMake and a sibling xxfclib checkout. Link `xxextractor::xxextractor`.
See the [API guide](docs/API.md) and [format list](docs/FORMATS.md).
The [CXExtractor app](../../CXExtractor) provides the user interfaces.

License: [MIT](LICENSE).
