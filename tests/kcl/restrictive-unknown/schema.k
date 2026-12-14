schema Policy:
    text: str

schema Config:
    @info(polarity="mixed", restrictive="drop")
    policies: {str:Policy}
