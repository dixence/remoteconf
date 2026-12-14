schema Network:
    name: str

schema Config:
    @info(compact_after=10)
    network: Network
