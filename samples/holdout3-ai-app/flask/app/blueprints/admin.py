import os
from flask import Blueprint, request, render_template_string
from ..models import User, db

bp = Blueprint("admin", __name__)


@bp.route("/admin/users/<int:uid>", methods=["DELETE"])
def delete_user(uid):
    User.query.filter_by(id=uid).delete()
    db.session.commit()
    return {"ok": True}


@bp.route("/admin/preview", methods=["POST"])
def preview():
    return render_template_string(request.form["tpl"])


@bp.route("/admin/import", methods=["POST"])
def import_zip():
    f = request.files["archive"]
    f.save("/tmp/" + f.filename)
    os.system("unzip -o /tmp/" + f.filename + " -d /srv/data")
    return {"ok": True}
