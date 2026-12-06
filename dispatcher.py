from plugin_base import StegoPlugin


class FakeImagePlugin(StegoPlugin):
    """A dummy plugin that pretends to handle images, just to test routing."""

    def supported_formats(self) -> list[str]:
        return ["png", "bmp"]

    def can_handle(self, filepath: str) -> bool:
        extension = filepath.split(".")[-1].lower()
        return extension in self.supported_formats()

    def analyze(self, filepath: str) -> dict:
        return {"plugin": "FakeImagePlugin", "message": f"Pretending to analyze {filepath}"}

    def embed(self, carrier_path: str, payload_path: str, password: str = None) -> str:
        return f"fake_output_{carrier_path}"

    def extract(self, carrier_path: str, password: str = None) -> str:
        return f"fake_extracted_from_{carrier_path}"


class FakeAudioPlugin(StegoPlugin):
    """A dummy plugin that pretends to handle audio files."""

    def supported_formats(self) -> list[str]:
        return ["wav"]

    def can_handle(self, filepath: str) -> bool:
        extension = filepath.split(".")[-1].lower()
        return extension in self.supported_formats()

    def analyze(self, filepath: str) -> dict:
        return {"plugin": "FakeAudioPlugin", "message": f"Pretending to analyze {filepath}"}

    def embed(self, carrier_path: str, payload_path: str, password: str = None) -> str:
        return f"fake_output_{carrier_path}"

    def extract(self, carrier_path: str, password: str = None) -> str:
        return f"fake_extracted_from_{carrier_path}"
class FakeDocumentPlugin(StegoPlugin):
    def supported_formats(self) -> list[str]:
        return ["pdf", "docx"]

    def can_handle(self, filepath: str) -> bool:
        extension = filepath.split(".")[-1].lower()
        return extension in self.supported_formats()

    def analyze(self, filepath: str) -> dict:
        return {"plugin": "FakeDocumentPlugin", "message": f"Pretending to analyze {filepath}"}

    def embed(self, carrier_path: str, payload_path: str, password: str = None) -> str:
        return f"fake_output_{carrier_path}"

    def extract(self, carrier_path: str, password: str = None) -> str:
        return f"fake_extracted_from_{carrier_path}"
class Dispatcher:
    def __init__(self):
        self.plugins: list[StegoPlugin] = []

    def register(self, plugin: StegoPlugin):
        self.plugins.append(plugin)

    def get_plugin_for(self, filepath: str) -> StegoPlugin:
        for plugin in self.plugins:
            if plugin.can_handle(filepath):
                return plugin
        raise ValueError(f"No plugin found for file: {filepath}")

    def analyze(self, filepath: str) -> dict:
        plugin = self.get_plugin_for(filepath)
        return plugin.analyze(filepath)