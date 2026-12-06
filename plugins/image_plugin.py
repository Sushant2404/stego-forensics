import subprocess
import json
import magic
from PIL import Image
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

    def check_appended_data(self, filepath: str) -> dict:
        with open(filepath, "rb") as f:
            data = f.read()

        iend_marker = b"IEND"
        iend_position = data.find(iend_marker)

        if iend_position == -1:
            return {"error": "IEND marker not found — not a valid PNG or corrupted"}

        end_of_iend_chunk = iend_position + len(iend_marker) + 4
        total_file_size = len(data)
        appended_bytes = total_file_size - end_of_iend_chunk

        return {
            "total_file_size": total_file_size,
            "official_end_position": end_of_iend_chunk,
            "appended_bytes_count": appended_bytes,
            "has_appended_data": appended_bytes > 0,
        }

    def analyze(self, filepath: str) -> dict:
        detected_type = magic.from_file(filepath)
        mime_type = magic.from_file(filepath, mime=True)
        claimed_extension = filepath.split(".")[-1].lower()
        extension_matches = claimed_extension in mime_type
        metadata = self.get_metadata(filepath)
        appended_data_check = self.check_appended_data(filepath)

        return {
            "filepath": filepath,
            "claimed_extension": claimed_extension,
            "detected_type": detected_type,
            "mime_type": mime_type,
            "extension_matches": extension_matches,
            "metadata": metadata,
            "appended_data": appended_data_check,
        }

    def _text_to_bits(self, text: str) -> str:
        bits = ""
        for byte in text.encode("utf-8"):
            bits += format(byte, "08b")
        return bits

    def _bits_to_text(self, bits: str) -> str:
        byte_chunks = [bits[i:i+8] for i in range(0, len(bits), 8)]
        byte_values = [int(chunk, 2) for chunk in byte_chunks]
        return bytes(byte_values).decode("utf-8")

    def embed(self, carrier_path: str, payload_path: str, password: str = None) -> str:
        with open(payload_path, "r") as f:
            secret_message = f.read()

        message_bits = self._text_to_bits(secret_message)
        length_bits = format(len(message_bits), "032b")
        full_bits = length_bits + message_bits

        img = Image.open(carrier_path).convert("RGB")
        pixels = img.load()
        width, height = img.size

        bit_index = 0
        for y in range(height):
            for x in range(width):
                if bit_index >= len(full_bits):
                    break
                r, g, b = pixels[x, y]
                bit = int(full_bits[bit_index])
                new_r = (r & ~1) | bit
                pixels[x, y] = (new_r, g, b)
                bit_index += 1
            if bit_index >= len(full_bits):
                break

        output_path = carrier_path.replace(".png", "_embedded.png")
        img.save(output_path)
        return output_path

    def extract(self, carrier_path: str, password: str = None) -> str:
        img = Image.open(carrier_path).convert("RGB")
        pixels = img.load()
        width, height = img.size

        length_bits = ""
        bit_index = 0
        for y in range(height):
            for x in range(width):
                if bit_index >= 32:
                    break
                r, g, b = pixels[x, y]
                length_bits += str(r & 1)
                bit_index += 1
            if bit_index >= 32:
                break

        message_length = int(length_bits, 2)

        message_bits = ""
        bit_index = 0
        total_bits_needed = 32 + message_length
        for y in range(height):
            for x in range(width):
                if bit_index < 32:
                    bit_index += 1
                    continue
                if bit_index >= total_bits_needed:
                    break
                r, g, b = pixels[x, y]
                message_bits += str(r & 1)
                bit_index += 1
            if bit_index >= total_bits_needed:
                break

        recovered_message = self._bits_to_text(message_bits)
        output_path = carrier_path.replace(".png", "_extracted.txt")
        with open(output_path, "w") as f:
            f.write(recovered_message)
        return output_path
    