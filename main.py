from dispatcher import Dispatcher, FakeAudioPlugin, FakeDocumentPlugin
from plugins.image_plugin import ImagePlugin

plugin = ImagePlugin()
output = plugin.embed("test.png", "secret.txt")
print(f"Embedded into: {output}")

extracted = plugin.extract(output)
print(f"Extracted to: {extracted}")

with open(extracted, "r") as f:
    print(f"Recovered message: {f.read()}")