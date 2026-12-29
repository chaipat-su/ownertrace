"""A small application that shows the comparison in a pull request."""

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import OAuth2PasswordBearer
from sqlmodel import Session, select

from .models import Order, User, get_session, user_of

app = FastAPI()
scheme = OAuth2PasswordBearer(tokenUrl="login")


def current_user(token: str = Depends(scheme), db: Session = Depends(get_session)) -> User:
    user = user_of(db, token)
    if user is None:
        raise HTTPException(status_code=401)
    return user


def admin(user: User = Depends(current_user)) -> User:
    if not user.is_admin:
        raise HTTPException(status_code=403)
    return user


@app.get("/orders/{order_id}")
def read_order(
    order_id: int, db: Session = Depends(get_session), user: User = Depends(current_user)
):
    query = select(Order).where(Order.id == order_id)
    return db.exec(query).first()


@app.delete("/orders/{order_id}")
def delete_order(
    order_id: int, db: Session = Depends(get_session), _: User = Depends(current_user)
):
    db.delete(db.get(Order, order_id))


@app.get("/export")
def export(db: Session = Depends(get_session)):
    return db.exec(select(Order)).all()
