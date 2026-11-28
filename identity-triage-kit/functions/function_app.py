"""Azure Functions (Python v2 programming model): HTTP binding only. Logic lives in handlers.py
and itk/, which tools/build_function.py packages alongside this file.

Auth: function key (AuthLevel.FUNCTION). The Logic App gets the key from Bicep via listKeys().
Production hardening: Entra ID auth on the Function (Easy Auth), with the playbook's managed
identity as the only allowed caller.
"""
import json
import logging

import azure.functions as func

from handlers import BadRequest, handle_plan, handle_score

app = func.FunctionApp(http_auth_level=func.AuthLevel.FUNCTION)


def _respond(fn, req: func.HttpRequest) -> func.HttpResponse:
    try:
        body = req.get_json()
        out = fn(body)
        return func.HttpResponse(json.dumps(out, default=str), mimetype="application/json")
    except (BadRequest, ValueError) as e:
        return func.HttpResponse(json.dumps({"error": str(e)}), status_code=400, mimetype="application/json")
    except Exception:  # never leak internals to the caller; the full trace goes to App Insights
        logging.exception("triage function failed")
        return func.HttpResponse(json.dumps({"error": "internal error"}), status_code=500,
                                 mimetype="application/json")


@app.route(route="plan", methods=["POST"])
def plan_route(req: func.HttpRequest) -> func.HttpResponse:
    return _respond(handle_plan, req)


@app.route(route="score", methods=["POST"])
def score_route(req: func.HttpRequest) -> func.HttpResponse:
    return _respond(handle_score, req)
