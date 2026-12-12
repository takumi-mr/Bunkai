protocol Counter {
    func add(_ amount: Int) -> Int
}

final class BunkaiCounter: Counter {
    private var value = 0

    @inline(never)
    func add(_ amount: Int) -> Int {
        value += amount
        return value
    }
}

@inline(never)
func next<C: Counter>(_ counter: C, amount: Int) -> Int {
    counter.add(amount)
}

let counter = BunkaiCounter()
print(next(counter, amount: CommandLine.arguments.count))
