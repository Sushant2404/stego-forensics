import subprocess
import json
import magic
from plugin_base import StegoPlugin


class ImagePlugin(StegoPlugin):

    def supported_formats(self) -> list[str]:
        return ["png", "bmp", "jpg", "jpeg"]

    def can_handle(self, filepath: str) -> bool:
        extension = filepath.split(".")[-1].lower()
        return extension in self.supported_formats()

    def get_metadata(self, filepath: str) -> dict:
        result = subprocess.run(
            ["exiftool", "-json", filepath],
            capture_output=True,
            text=True
        )
        data = json.loads(result.stdout)
        return data[0]

    def analyze(self, filepath: str) -> dict:
        detected_type = magic.from_file(filepath)
        mime_type = magic.from_file(filepath, mime=True)

        claimed_extension = filepath.split(".")[-1].lower()
        extension_matches = claimed_extension in mime_type

        metadata = self.get_metadata(filepath)

        return {
            "filepath": filepath,
            "claimed_extension": claimed_extension,
            "detected_type": detected_type,
            "mime_type": mime_type,
            "extension_matches": extension_matches,
            "metadata": metadata,
        }

    def embed(self, carrier_path: str, payload_path: str, password: str = None) -> str:
        return f"fake_output_{carrier_path}"

    def extract(self, carrier_path: str, password: str = None) -> str:
        return f"fake_extracted_from_{carrier_path}"