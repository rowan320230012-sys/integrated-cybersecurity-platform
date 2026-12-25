from pathlib import Path

import pytest

SAMPLE = Path(__file__).parents[1] / "samples" / "fictional_circular.pdf"


@pytest.mark.parametrize("path", ["/", "/knowledge", "/knowledge?q=breach", "/mappings", "/mappings?a=EGYPT-PDPL",
                                  "/gaps", "/policies", "/policies.md", "/ai", "/trace", "/trace?control=CTL-01",
                                  "/conflicts", "/risk", "/ask?q=breach", "/export.json", "/health"])
def test_every_page_opens(client, path):
    assert client.get(path).status_code == 200


def test_upload_through_the_screen(client):
    with SAMPLE.open("rb") as handle:
        reply = client.post("/upload", data={"framework": "DEMO"}, files={"file": ("c.pdf", handle, "application/pdf")})
    assert "Indexed 5 clauses" in reply.text
    assert "obligation, not recognised" in reply.text


def test_remove_button(client):
    from grc.compliance import store
    client.post("/upload", data={"framework": "DEMO"}, files={"file": ("c.pdf", SAMPLE.read_bytes(), "application/pdf")})
    doc_id = store.documents()[-1]["doc_id"]
    assert "Document removed" in client.post("/documents/delete", data={"doc_id": doc_id}).text
    assert "Not removed" in client.post("/documents/delete", data={"doc_id": "core"}).text


def test_uploaded_text_is_escaped(client):
    from grc.compliance.samples.make_sample_pdf import make_pdf
    data = make_pdf([["Article 1 X", "Firms must delete <script>alert[1]</script> data."]])
    reply = client.post("/upload", data={"framework": "XSS"}, files={"file": ("x.pdf", data, "application/pdf")})
    assert "<script>alert" not in reply.text and "&lt;script&gt;" in reply.text


def test_other_websites_cannot_post_or_rename_the_host(client):
    reply = client.post("/review", data={"item": "x", "status": "approved"}, headers={"Origin": "http://evil.example"})
    assert reply.status_code == 403
    assert client.get("/", headers={"Host": "evil.example"}).status_code == 400
    reply = client.post("/review", data={"item": "x", "status": "approved", "return_to": "//evil.example"},
                        follow_redirects=False)
    assert reply.headers["location"].startswith("/?message=")
