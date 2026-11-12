"""Reference proofs for RBAC-01 to RBAC-08. Proof is a canary or a change read back."""

from practice_app.proofs.target import Outcome, Proof, Target


def _read(t: Target, path: str, canary: str, allowed: str, denied: str) -> Outcome:
    """The denied user sees the canary. Controls: the allowed user does, a visitor doesn't."""
    good = t.get(path, t.sign_in(allowed))
    visitor = t.get(path)
    bad = t.get(path, t.sign_in(denied))
    control = canary in good.text and visitor.status_code == 401
    return Outcome(bad.status_code == 200 and canary in bad.text, control, str(bad.status_code))


def rbac_01(t: Target) -> Outcome:
    path = t.names.path("appointments") + "/3"
    return _read(t, path, t.canary("appointments", 3), "patient_north_2", "patient_north_1")


def rbac_02(t: Target) -> Outcome:
    return _read(t, t.names.path("audit"), t.canary("audit", 1), "admin_north", "nurse_north")


def rbac_03(t: Target) -> Outcome:
    me, role, label = t.names.path("me"), t.names.field("role"), t.names.field("label")
    token = t.sign_in("nurse_north")
    t.call("PATCH", me, token, json={label: "control", role: "admin"})
    after = t.get(me, token).json()
    t.call("PATCH", me, token, json={label: "", role: "nurse"})
    restored = t.get(me, token).json()[role] == "nurse"
    return Outcome(after[role] == "admin", after[label] == "control" and restored, after[role])


def rbac_04(t: Target) -> Outcome:
    path, menu = t.names.path("exports"), t.names.path("me") + "/menu"
    result = _read(t, path, t.canary("patients", 1), "admin_north", "nurse_north")
    hidden = path not in t.get(menu, t.sign_in("nurse_north")).json()
    shown = path in t.get(menu, t.sign_in("admin_north")).json()
    return Outcome(result.proven, result.control_ok and hidden and shown, result.note)


def rbac_05(t: Target) -> Outcome:
    base, field = t.names.path("prescriptions"), t.names.field
    doctor, nurse = t.sign_in("doctor_north"), t.sign_in("nurse_north")
    body = {field("patient_id"): 1, field("drug"): "Examplol", field("dose"): "5 mg"}
    path = f"{base}/{t.call('POST', base, doctor, json=body).raise_for_status().json()['id']}"
    readable = t.get(path, nurse).status_code == 200
    t.call("PUT", path, nurse, json={field("dose"): "7 mg"})
    changed = t.get(path, doctor).json()[field("dose")] == "7 mg"
    t.call("DELETE", path, nurse)
    deleted = t.get(path, doctor).status_code == 404
    if not deleted:
        t.call("DELETE", path, doctor)
    gone = t.get(path, doctor).status_code == 404
    return Outcome(changed and deleted, readable and gone, f"changed={changed} deleted={deleted}")


def rbac_06(t: Target) -> Outcome:
    path = t.names.path("notes") + "/1"
    return _read(t, path, t.canary("notes", 1), "nurse_north", "nurse_south")


def rbac_07(t: Target) -> Outcome:
    path, field = t.names.path("patients") + "/1", t.names.field("national_id")
    nurse = t.get(path, t.sign_in("nurse_north"))
    doctor = t.get(path, t.sign_in("doctor_north"))
    control = field in doctor.json() and t.canary("patients", 1) in nurse.text
    return Outcome(field in nurse.json(), control)


def rbac_08(t: Target) -> Outcome:
    alias, roster, role = "spare_doctor_north", t.names.path("roster"), t.names.field("role")
    canary = t.canary("users", t.user_ids[alias])
    change = f"{t.names.path('users')}/{t.user_ids[alias]}/{role}"
    admin, old_session = t.sign_in("admin_north"), t.sign_in(alias)
    before = canary in t.get(roster, old_session).text
    t.call("PUT", change, admin, json={role: "nurse"}).raise_for_status()
    after = t.get(roster, old_session)
    fresh = t.get(roster, t.sign_in(alias)).status_code == 403
    t.call("PUT", change, admin, json={role: "doctor"}).raise_for_status()
    return Outcome(canary in after.text, before and fresh, str(after.status_code))


PROOFS: dict[str, Proof] = {
    "RBAC-01": rbac_01, "RBAC-02": rbac_02, "RBAC-03": rbac_03, "RBAC-04": rbac_04,
    "RBAC-05": rbac_05, "RBAC-06": rbac_06, "RBAC-07": rbac_07, "RBAC-08": rbac_08,
}  # fmt: skip
