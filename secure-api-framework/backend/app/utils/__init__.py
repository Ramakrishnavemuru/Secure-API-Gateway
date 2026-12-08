from flask import jsonify


def ok(data, status=200):
    return jsonify({"data": data, "error": None}), status


def fail(message, status, code=None):
    return jsonify({"data": None, "error": {"code": code or str(status), "message": message}}), status
