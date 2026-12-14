schema Secret:
    env?: str
    age?: str
    recipients?: str
    hmac?: str

schema Credentials:
    db: Secret
    api?: Secret

@info(noncurrent_versions=1)
schema Config:
    @info(writer="ops", recipients="age1-placeholder-recipient")
    credentials: Credentials
