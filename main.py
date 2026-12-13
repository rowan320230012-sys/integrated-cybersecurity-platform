
from fastapi import FastAPI

app = FastAPI(
    title="Integrated Cybersecurity Platform",
    description="Shared API for Red, Blue, and GRC teams",
    version="1.0.0"
)

@app.get("/")
def home():
    return {
        "message": "Integrated Cybersecurity Platform is running!"
    }
