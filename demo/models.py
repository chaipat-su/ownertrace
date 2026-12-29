from sqlmodel import Field, Session, SQLModel, create_engine, select

engine = create_engine("sqlite://")


class User(SQLModel, table=True):
    id: int = Field(primary_key=True)
    token: str
    is_admin: bool = False


class Order(SQLModel, table=True):
    id: int = Field(primary_key=True)
    user_id: int = Field(foreign_key="user.id")


def get_session():
    with Session(engine) as session:
        yield session


def user_of(db: Session, token: str) -> User | None:
    return db.exec(select(User).where(User.token == token)).first()
