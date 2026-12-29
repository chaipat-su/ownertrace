package shop;

import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

interface OrderRepository extends JpaRepository<Order, Long> {

    Optional<Order> findByIdAndOwner(Long id, String owner);
}
