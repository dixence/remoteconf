schema Config:
    @info(polarity="widen", order=['low', 'high'])
    level: str
    @info(order=[False, True])
    open: bool
