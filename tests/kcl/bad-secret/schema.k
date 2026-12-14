schema Secret:
    env: str

schema Config:
    @info(recipients="age1-placeholder-recipient")
    password: Secret
