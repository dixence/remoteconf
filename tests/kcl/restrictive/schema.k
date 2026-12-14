schema Policy:
    text: str

schema Team:
    members: [str]

schema Config:
    @info(polarity="mixed", restrictive="program")
    policies: {str:Policy}
    @info(restrictive="keep_last")
    teams: {str:Team}
