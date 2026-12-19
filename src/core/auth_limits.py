from src.core.rate_limit import Rule

LOGIN_IP = Rule("login:ip", limit=30, window_seconds=600)
LOGIN_IP_EMAIL = Rule("login:ip-email", limit=5, window_seconds=600)
LOGIN_EMAIL = Rule("login:email", limit=50, window_seconds=3600)

REGISTER_IP = Rule("register:ip", limit=10, window_seconds=3600)
REGISTER_EMAIL = Rule("register:email", limit=5, window_seconds=3600)

FORGOT_IP = Rule("forgot:ip", limit=10, window_seconds=3600)
FORGOT_EMAIL = Rule("forgot:email", limit=3, window_seconds=3600)

RESET_IP = Rule("reset:ip", limit=10, window_seconds=900)