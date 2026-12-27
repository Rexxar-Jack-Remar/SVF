// Copyright 2014, Hong Kong University of Science and Technology. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

/*
 * Implementation of the Treap balanced tree.
 *
 * by Xiao Xiao
 * initial: 2012.9
 */

#include "treap.hh"
#include <algorithm>
#include <climits>
#include <cstdlib>

using namespace std;

TreapNode::TreapNode( VLine *r )
{
  data = r;
  max_y2 = r->y2;
  max_x2 = r->get_type() == SIG_RECT ? ((Rectangle*)r)->x2 : INT_MIN;
  rkey = std::rand();
  left = right = NULL;
}

static int subtree_max_y2( TreapNode* p )
{
  return p ? p->max_y2 : -1;
}

static int subtree_max_x2( TreapNode* p )
{
  return p ? p->max_x2 : INT_MIN;
}

static void refresh( TreapNode* p )
{
  if (p) {
    p->max_y2 = std::max(p->data->y2,
                         std::max(subtree_max_y2(p->left),
                                  subtree_max_y2(p->right)));
    p->max_x2 = std::max(
        p->data->get_type() == SIG_RECT ? ((Rectangle*)p->data)->x2 : INT_MIN,
        std::max(subtree_max_x2(p->left), subtree_max_x2(p->right)));
  }
}

static struct TreapNode* 
rotate_left( struct TreapNode *p )
{
  struct TreapNode *t;
  
  t = p -> right;
  p -> right = t -> left;
  t -> left = p;
  
  refresh(p);
  refresh(t);
  return t; 
}

static struct TreapNode* 
rotate_right( struct TreapNode *p )
{
  struct TreapNode *t;

  t = p -> left;
  p -> left = t -> right;
  t -> right = p;
  refresh(p);
  refresh(t);
  return t;
}

static TreapNode*
remove_node( TreapNode* p )
{
  // case 1
  if ( p->left == NULL ) {
    TreapNode* right = p->right;
    delete p;
    return right;
  }
  
  // case 2
  if ( p->right == NULL ) {
    TreapNode* left = p->left;
    delete p;
    return left;
  }
  
  // case 3
  if ( p->left->rkey <= p->right->rkey ) {
    // Using left child as the new root
    p = rotate_right(p);
    p->right = remove_node( p->right ); 
  }
  else {
    p = rotate_left(p);
    p->left = remove_node( p->left );
  }
  
  refresh(p);
  return p;
}

// -------------------------------------------------------

// Find a figure whose interval covers y. The subtree maximum lets us skip
// branches that cannot contain a covering figure, including duplicate y1 keys.
struct VLine* 
find_treap( struct TreapNode *p, int y )
{
  if (p == NULL || p->max_y2 < y)
    return NULL;
  if (p->data->y1 > y)
    return find_treap(p->left, y);
  if (VLine* result = find_treap(p->right, y))
    return result;
  if (p->data->y2 >= y)
    return p->data;
  return find_treap(p->left, y);
}

// Find a rectangle covering both x and y. A y-covering rectangle at the same
// segment-tree node may extend only to part of that node's x range.
Rectangle*
find_rectangle_treap( struct TreapNode* p, int x, int y )
{
  if (p == NULL || p->max_y2 < y || p->max_x2 < x)
    return NULL;
  if (p->data->y1 > y)
    return find_rectangle_treap(p->left, x, y);
  if (Rectangle* result = find_rectangle_treap(p->right, x, y))
    return result;
  if (p->data->get_type() == SIG_RECT) {
    Rectangle* r = (Rectangle*)p->data;
    if (r->x1 <= x && x <= r->x2 && r->y2 >= y)
      return r;
  }
  return find_rectangle_treap(p->left, x, y);
}

// We sort the treap nodes by the lower y axis of the contained shapes
struct TreapNode* 
insert_treap( struct TreapNode* p, VLine *r )
{
  if ( p == NULL ) {
    // Now we create a new tree node
    p = new TreapNode(r);
  }
  else {
    if ( r->y1 < p->data->y1 ) {
      p->left = insert_treap( p->left, r );
      if ( p->left->rkey < p->rkey ) p = rotate_right( p );
    }
    else {
      p->right = insert_treap( p->right, r );
      if ( p->right->rkey < p->rkey ) p = rotate_left( p );
    }
  }
  refresh(p);
  return p;
}

// Remove the specified figure. Multiple figures may share the same lower
// bound, so matching only by y1 can remove another figure at that position.
struct TreapNode*
remove_treap( struct TreapNode* p, VLine* target )
{
  if ( p == NULL || target == NULL ) return p;

  int y1 = p->data->y1;
  
  if ( p->data == target ) return remove_node(p);
  else if ( y1 > target->y1 ) {
    p->left = remove_treap( p->left, target );
  }
  else {
    // Equal lower bounds are inserted into the right subtree.
    p->right = remove_treap( p->right, target );
  }

  refresh(p);
  return p;
}

// Inorder traversal of treap and collect the figures
void 
inorder_treap( TreapNode *p, VECTOR(VLine*) &collector )
{
  if ( p == NULL ) return;
  
  if ( p->left != NULL )
    inorder_treap( p->left, collector );
  
  collector.push_back(p->data);
  
  if ( p->right != NULL )
    inorder_treap( p->right, collector );
}


void
clean_treap( struct TreapNode* p )
{
  if ( p == NULL ) return;

  if ( p->left != NULL )
    clean_treap( p->left );

  if ( p->right != NULL )
    clean_treap( p->right );
  
  delete p;
}

