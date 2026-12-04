import json
import logging
from app.notification.notification_client import NotificationClient


class CustomerGrowthAnalysisJob:
    def __init__(self, notification: NotificationClient):
        self.notification = notification

    def execute(self, job_run_id: str) -> dict:
        logging.getLogger(__name__).info(
            json.dumps(
                {
                    "event": "customer_growth.analysis.completed",
                    "job_run_id": job_run_id,
                    "growth_rate": 0.25,
                }
            )
        )
        return self.notification.send(
            {
                "jobRunId": job_run_id,
                "growthRate": 0.25,
                "component": "python-sqlalchemy",
            }
        )
