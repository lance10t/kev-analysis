from dataclasses import asdict

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.analytics.alerts import compute_alerts
from app.db import get_session
from app.schemas import AlertOut

router = APIRouter()


@router.get("/alerts", response_model=list[AlertOut])
def get_alerts(s: Session = Depends(get_session)) -> list[AlertOut]:
    return [AlertOut(**asdict(a)) for a in compute_alerts(s)]
