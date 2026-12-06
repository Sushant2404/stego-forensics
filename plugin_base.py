from abc import ABC, abstractmethod


class StegoPlugin(ABC):
    """
    This is the CONTRACT. Every plugin (image, audio, document)
    must inherit from this and implement all 5 methods below.
    """

    @abstractmethod
    def supported_formats(self) -> list[str]:
        """Return a list of file extensions this plugin handles, e.g. ['png', 'bmp']"""
        pass

    @abstractmethod
    def can_handle(self, filepath: str) -> bool:
        """Return True if this plugin can process the given file."""
        pass

    @abstractmethod
    def analyze(self, filepath: str) -> dict:
        """Inspect the file and return findings as a dictionary."""
        pass

    @abstractmethod
    def embed(self, carrier_path: str, payload_path: str, password: str = None) -> str:
        """Hide payload_path inside carrier_path. Return path to output file."""
        pass

    @abstractmethod
    def extract(self, carrier_path: str, password: str = None) -> str:
        """Pull hidden data out of carrier_path. Return path to extracted file."""
        pass