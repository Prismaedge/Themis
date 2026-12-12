from pathlib import Path

from PIL import Image
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas

fixtures = Path(__file__).resolve().parents[1] / "fixtures"
fixtures.mkdir(exist_ok=True)
page = canvas.Canvas(str(fixtures / "text-bearing.pdf"), pagesize=letter)
page.drawString(72, 720, "synthetic PDF marker")
page.save()
image_path = fixtures / "image-only.png"
Image.new("RGB", (8, 8), "white").save(image_path)
page = canvas.Canvas(str(fixtures / "image-only.pdf"), pagesize=letter)
page.drawImage(str(image_path), 72, 720, width=8, height=8)
page.save()
image_path.unlink()
