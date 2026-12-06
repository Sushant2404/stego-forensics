from dispatcher import Dispatcher, FakeAudioPlugin, FakeDocumentPlugin
from plugins.image_plugin import ImagePlugin

dispatcher = Dispatcher()
dispatcher.register(ImagePlugin())
dispatcher.register(FakeAudioPlugin())
dispatcher.register(FakeDocumentPlugin())

print(dispatcher.analyze("test.png"))