from dispatcher import Dispatcher, FakeImagePlugin, FakeAudioPlugin, FakeDocumentPlugin

dispatcher = Dispatcher()
dispatcher.register(FakeImagePlugin())
dispatcher.register(FakeAudioPlugin())
dispatcher.register(FakeDocumentPlugin())

print(dispatcher.analyze("test.png"))
print(dispatcher.analyze("test.wav"))
print(dispatcher.analyze("test.pdf"))