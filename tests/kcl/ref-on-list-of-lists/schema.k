schema Team:
    members: [str]

schema Grant:
    @info(ref="teams")
    by_team: [[str]]

schema Config:
    teams: {str:Team}
    grants: {str:Grant}
