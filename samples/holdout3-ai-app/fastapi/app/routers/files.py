import jwt
from fastapi import APIRouter, Depends, Request
from fastapi.responses import FileResponse
from sqlalchemy import text

from ..deps import current_user, get_db
from ..billing import mark_paid

router = APIRouter()


@router.get("/download")
def download(name: str, user=Depends(current_user)):
    return FileResponse(f"/data/{user.id}/{name}")


@router.get("/lookup")
def lookup(email: str, db=Depends(get_db)):
    return db.execute(text(f"SELECT * FROM users WHERE email = '{email}'")).fetchall()


@router.post("/billing/webhook")
async def billing_webhook(request: Request):
    payload = await request.json()
    if payload["type"] == "payment.succeeded":
        mark_paid(payload["order_id"])
    return {"ok": True}


def read_claims(token: str):
    return jwt.decode(token, options={"verify_signature": False})
