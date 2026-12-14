schema Team:
    members: [str]

schema Config:
    teams: {str:Team}
    motd?: str
