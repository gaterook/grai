package shop;

public final class Checkout implements OrderManager {
    private int available = 4;

    @Override
    public void addOrder(Order order) {
        if (order.quantity() <= 0 || order.quantity() > available) {
            throw new IllegalArgumentException("Insufficient stock");
        }
        reserve(order.quantity());
    }

    private void reserve(int quantity) {
        available -= quantity;
    }

    public int remaining() {
        return available;
    }
}
