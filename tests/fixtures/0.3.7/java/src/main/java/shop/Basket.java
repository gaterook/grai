package shop;

public final class Basket {
    private final OrderManager manager;

    public Basket(OrderManager manager) {
        this.manager = manager;
    }

    public void buy(Order order) {
        if (order == null) return;
        manager.addOrder(order);
    }
}
