schema Site:
    text: str
    @info(values_polarity="widen")
    chains: {str:str}

schema Config:
    site: Site
    @info(whole=True, values_polarity="narrow")
    labels: {str:str}
    @info(depth=2)
    nested: {str:{str:int}}
