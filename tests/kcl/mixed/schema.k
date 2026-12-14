schema Policy:
    @info(polarity="widen")
    text: str

@info(noncurrent_versions=1)
schema Config:
    @info(polarity="mixed", writer="security")
    policies: {str:Policy}
