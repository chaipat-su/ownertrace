package shop;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

@Entity
@Table(name = "orders")
class Order {

    @Id
    private Long id;
    private String owner;
    private String address;
    private boolean refunded;

    public Long getId() {
        return id;
    }

    public String getOwner() {
        return owner;
    }

    public String getAddress() {
        return address;
    }

    public void markRefunded() {
        refunded = true;
    }
}
