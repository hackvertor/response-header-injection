<?php
header("Content-Encoding: deflate");
?>
{"data":"<?=htmlspecialchars($_GET['x'])?>"}
