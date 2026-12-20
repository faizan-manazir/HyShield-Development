"""Start the dashboard:  python run.py"""
import uvicorn

from app import config

if __name__ == "__main__":
    print(f"\n  HyShield SIEM  ->  http://{config.HOST}:{config.PORT}\n  Reading log    ->  {config.LOG_PATH}\n")
    # Keep the direct peer available for the login limiter's proxy trust check.
    uvicorn.run("app.main:app", host=config.HOST, port=config.PORT, proxy_headers=False)
