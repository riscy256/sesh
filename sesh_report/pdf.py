"""Optional PDF export of the HTML report, using its print styling."""

import os
from pathlib import Path
import tempfile


def render_pdf(html_path: Path, pdf_path: Path) -> None:
    try:
        from weasyprint import HTML
    except (ImportError, OSError) as error:
        raise ValueError(
            "PDF output requires WeasyPrint and its system libraries. "
            "Install the optional PDF dependencies with: python -m pip install '.[pdf]'. "
            "See README.md for setup. The text and HTML reports have been saved."
        ) from error

    # Render the exact HTML already written, with no intermediate report model.
    # The generated document has inline CSS and no external assets to download.
    try:
        with tempfile.TemporaryDirectory(prefix=".sesh-pdf-", dir=pdf_path.parent) as directory:
            temporary = Path(directory) / "report.pdf"
            HTML(filename=str(html_path.resolve()), media_type="print").write_pdf(str(temporary))
            with temporary.open("rb") as stream:
                if stream.read(5) != b"%PDF-":
                    raise ValueError("renderer did not produce a PDF")
            os.replace(temporary, pdf_path)
    except Exception as error:
        raise ValueError(
            f"PDF export failed: {error}. The text and HTML reports have been saved."
        ) from error
