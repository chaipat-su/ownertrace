package shop;

import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import billing.client.InvoiceClient;

@RestController
class RefundController {

    private final OrderRepository orders;
    private final InvoiceClient invoices;

    RefundController(OrderRepository orders, InvoiceClient invoices) {
        this.orders = orders;
        this.invoices = invoices;
    }

    @PostMapping("/refunds/{orderId}")
    void refund(@PathVariable Long orderId) {
        Order order = orders.findById(orderId).orElseThrow();
        order.markRefunded();
        orders.save(order);
    }

    @PostMapping("/invoices/{invoiceId}/send")
    void send(@PathVariable Long invoiceId) {
        invoices.send(invoiceId);
    }
}
