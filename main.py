import argparse
from dispatcher import Dispatcher
from plugins.image_plugin import ImagePlugin
from plugins.document_plugin import DocumentPlugin
from plugins.audio_plugin import AudioPlugin

def build_dispatcher():
    dispatcher = Dispatcher()
    dispatcher.register(ImagePlugin())
    dispatcher.register(AudioPlugin())
    dispatcher.register(DocumentPlugin())
    return dispatcher


def main():
    parser = argparse.ArgumentParser(description="Steganography & Digital Forensics Toolkit")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # analyze command: stegotool analyze <file>
    analyze_parser = subparsers.add_parser("analyze", help="Analyze a file for hidden data/metadata")
    analyze_parser.add_argument("file", help="Path to the file to analyze")

    # embed command: stegotool embed <carrier> <payload> [--password X]
    embed_parser = subparsers.add_parser("embed", help="Hide a payload inside a carrier file")
    embed_parser.add_argument("carrier", help="Path to the carrier file (e.g. image)")
    embed_parser.add_argument("payload", help="Path to the file/message to hide")
    embed_parser.add_argument("--password", default=None, help="Optional password for encryption")

    # extract command: stegotool extract <carrier> [--password X]
    extract_parser = subparsers.add_parser("extract", help="Extract hidden data from a file")
    extract_parser.add_argument("carrier", help="Path to the carrier file")
    extract_parser.add_argument("--password", default=None, help="Optional password for decryption")

    args = parser.parse_args()
    dispatcher = build_dispatcher()

    if args.command == "analyze":
        result = dispatcher.get_plugin_for(args.file).analyze(args.file)
        print(result)

    elif args.command == "embed":
        plugin = dispatcher.get_plugin_for(args.carrier)
        output = plugin.embed(args.carrier, args.payload, args.password)
        print(f"Embedded successfully: {output}")

    elif args.command == "extract":
        plugin = dispatcher.get_plugin_for(args.carrier)
        output = plugin.extract(args.carrier, args.password)
        print(f"Extracted successfully: {output}")


if __name__ == "__main__":
    main()