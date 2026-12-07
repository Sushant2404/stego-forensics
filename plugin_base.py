from abc import ABC, abstractmethod


class StegoPlugin(ABC):
   
    @abstractmethod
    def supported_formats(self) -> list[str]:
        pass

    @abstractmethod
    def can_handle(self, filepath: str) -> bool:
        pass

    @abstractmethod
    def analyze(self, filepath: str) -> dict:
        pass

    @abstractmethod
    def embed(self, carrier_path: str, payload_path: str, password: str = None) -> str:
        pass

    @abstractmethod
    def extract(self, carrier_path: str, password: str = None) -> str:
        pass