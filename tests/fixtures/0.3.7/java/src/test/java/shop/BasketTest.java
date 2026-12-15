package shop;

public final class BasketTest {
    public static void main(String[] args) {
        Checkout checkout = new Checkout();
        Basket basket = new Basket(checkout);
        basket.buy(new Order("tea", 2));
        if (checkout.remaining() != 2) throw new AssertionError();
    }
}
