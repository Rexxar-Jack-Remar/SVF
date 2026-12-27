#include "treap.hh"

#include <climits>
#include <cstdio>
#include <cstdlib>
#include <initializer_list>

namespace
{
bool contains(TreapNode* node, const VLine* target)
{
    return node &&
           (node->data == target || contains(node->left, target) ||
            contains(node->right, target));
}

bool covers(TreapNode* node, int y)
{
    const VLine* line = find_treap(node, y);
    return line && line->y1 <= y && line->y2 >= y;
}

void require(bool condition, const char* message)
{
    if (!condition)
    {
        std::fprintf(stderr, "pestrie treap test failed: %s\n", message);
        std::abort();
    }
}
}

int main()
{
    VLine lower(5, 12), shortLine(10, 15), longLine(10, 20),
        longest(10, 25), higher(12, 13);
    TreapNode* root = nullptr;
    for (VLine* figure :
         {&lower, &shortLine, &longLine, &longest, &higher})
        root = insert_treap(root, figure);

    // Equal lower bounds need not have equal upper bounds.
    require(covers(root, 18), "duplicate y1 lookup must cover y=18");
    require(covers(root, 22), "duplicate y1 lookup must cover y=22");

    // Removing a duplicate y1 figure must not remove another figure at y1=10.
    root = remove_treap(root, &longLine);
    require(!contains(root, &longLine), "target figure was not removed");
    require(contains(root, &shortLine), "same-y1 figure was removed");
    require(contains(root, &longest), "second same-y1 figure was removed");
    require(covers(root, 22), "lookup failed after object removal");

    clean_treap(root);

    Rectangle leftRect(1, 4, 10, 20), rightRect(8, 12, 10, 20);
    root = nullptr;
    root = insert_treap(root, &leftRect);
    root = insert_treap(root, &rightRect);
    require(find_rectangle_treap(root, 10, 18) == &rightRect,
            "rectangle lookup only matched y");
    clean_treap(root);

    VLine only(1, 2);
    root = insert_treap(nullptr, &only);
    root = remove_treap(root, &only);
    require(root == nullptr, "removing a tree's only node left a non-null root");

    TreapNode* duplicateRoot = new TreapNode(&shortLine);
    duplicateRoot->right = new TreapNode(&longLine);
    duplicateRoot->max_y2 = longLine.y2;
    duplicateRoot->max_x2 = INT_MIN;
    require(covers(duplicateRoot, 18),
            "first same-y1 figure incorrectly terminated lookup");
    clean_treap(duplicateRoot);

    Rectangle shortX(1, 4, 10, 20), wideX(8, 12, 10, 20);
    TreapNode* rectangleRoot = new TreapNode(&shortX);
    rectangleRoot->right = new TreapNode(&wideX);
    rectangleRoot->max_y2 = wideX.y2;
    rectangleRoot->max_x2 = wideX.x2;
    require(find_rectangle_treap(rectangleRoot, 10, 18) == &wideX,
            "rectangle lookup returned only a y-covering figure");
    clean_treap(rectangleRoot);
}
