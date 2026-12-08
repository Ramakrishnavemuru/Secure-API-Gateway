def user_public(user):
    return {"id": user.id, "username": user.username, "roles": [r.name for r in user.roles]}


def resource_public(resource):
    fields = {"id": resource.id, "owner_id": resource.owner_id}
    for name in ("label", "balance_cents", "item", "amount_cents", "title", "body"):
        if hasattr(resource, name):
            fields[name] = getattr(resource, name)
    return fields


def user_exposed(user):
    # Deliberately overbroad synthetic training response. No password hash or token is exposed.
    return {**user_public(user), "email": user.email, "internal_note": user.internal_note}
