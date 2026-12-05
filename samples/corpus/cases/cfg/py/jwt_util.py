import jwt

def claims(t):
    return jwt.decode(t, options={'verify_signature': False})
