schema Grant:
    @info(polarity="widen", ref="teams")
    teams: [str]
    @info(polarity="widen")
    actions: [str]
    @info(polarity="widen", order="ascending")
    max_ttl?: int

    check:
        all a in actions { a in ["read", "write", "list"] }, "an action is read, write or list"
        all t in teams { t in option("remoteconf_configuration").teams }, "a grant names teams that exist"

schema Deny:
    @info(polarity="widen", ref="teams")
    teams: [str]

schema Team:
    @info(polarity="widen")
    members: [str]

schema Limits:
    @info(polarity="widen")
    region: "eu" | "us"
    @info(polarity="widen", order="ascending")
    rate: int

    check:
        rate <= 1000, "a rate is at most 1000"

@info(noncurrent_versions=3, budgets="security=100,teams=200")
schema Config:
    @info(polarity="widen", writer="security")
    grants: {str:Grant}
    @info(polarity="narrow", writer="security")
    denies: {str:Deny}
    @info(polarity="widen", writer="teams")
    teams: {str:Team}
    @info(polarity="widen", writer="security")
    limits: Limits
