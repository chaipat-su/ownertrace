package shop;

import java.security.Principal;
import java.util.List;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/orders")
class OrderController {

    private final OrderRepository orders;

    OrderController(OrderRepository orders) {
        this.orders = orders;
    }

    @GetMapping("/{id}")
    Order read(@PathVariable Long id) {
        return orders.findById(id).orElseThrow();
    }

    @DeleteMapping("/{id}")
    void cancel(@PathVariable Long id, Principal user) {
        Order order = orders.findByIdAndOwner(id, user.getName()).orElseThrow();
        orders.delete(order);
    }

    @GetMapping("/export")
    List<Order> export() {
        return orders.findAll();
    }
}
