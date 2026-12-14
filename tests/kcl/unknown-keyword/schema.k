schema Team:
    @info(polarty="widen")
    members: [str]

schema Config:
    teams: {str:Team}
