import base64, hashlib, hmac, json, time
def canonical(value): return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False)
def sign(secret,timestamp,payload): return base64.urlsafe_b64encode(hmac.new(secret.encode(),f"{timestamp}.{canonical(payload)}".encode(),hashlib.sha256).digest()).rstrip(b"=").decode()
def verify(secret,timestamp,signature,payload):
    if not isinstance(timestamp,str) or not timestamp.isdigit() or abs(time.time()-int(timestamp))>300: return False
    return hmac.compare_digest(sign(secret,timestamp,payload),str(signature or ""))
