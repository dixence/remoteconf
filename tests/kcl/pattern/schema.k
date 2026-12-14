schema Vnet:
    @info(polarity="widen")
    flows: [str]

schema Network:
    name: str

schema Config:
    @info(writer="network")
    network: Network
    @info(polarity="widen", writer="{team}", budget=4, max_writers=20)
    vnets: {str:{str:Vnet}}
    @info(polarity="widen", writer="{team}")
    routes: {str:{str:str}}
